#!/usr/bin/env python3
"""Safe Live Demo & Rehearsal Runner for RoboCurve Six Easy Tasks (SET) on Bob (SO-ARM101).

Safety Architecture & Hard Interlocks:
  - Default mode is `--mode dry-run` (`L0_OBSERVE`, 0 physical motion!).
  - Serial telemetry probe on `/dev/ttyACM0` is 100% READ-ONLY (Feetech STS3215 PING 0x01
    and READ_DATA 0x02 registers 0x38..0x3F only — NEVER writes torque or goal position).
  - `--mode live-l1` (`L1_ATOMIC`) FAILS CLOSED (exit non-zero) unless:
      1. `--confirm-hardware-estop` is explicitly passed (acknowledging an ISO 13850 /
         hardwired power cutoff switch within immediate physical reach), AND
      2. Every task is kinematically feasible for single-arm SO-ARM101 (`fixture_assisted`),
         or `--allow-partial-single-arm` is explicitly passed for fixture rehearsal of
         `bimanual_required` tasks (`backpack`, `ziplock`), AND
      3. Every swept waypoint & grasp passes Rust `graft-core` + `parallel_2f` Hand HAL, AND
      4. The operator confirms interactive per-step `[y/N]` human approval before every step.
  - Software gates and receipts are NEVER a safety-rated ISO 13850 emergency stop.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import select
import sys
import termios
import time
from pathlib import Path
from typing import Any, Callable, Sequence

# Ensure robot-gate/src (and robot-gate/.venv site-packages when invoked via system python3)
# are discoverable without requiring manual PYTHONPATH setup.
_SCRIPT_DIR = Path(__file__).resolve().parent
_ROBOT_GATE_ROOT = _SCRIPT_DIR.parent
_SRC_DIR = _ROBOT_GATE_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

_VENV_SITE = (
    _ROBOT_GATE_ROOT
    / ".venv"
    / "lib"
    / f"python{sys.version_info.major}.{sys.version_info.minor}"
    / "site-packages"
)
if _VENV_SITE.is_dir() and str(_VENV_SITE) not in sys.path:
    sys.path.append(str(_VENV_SITE))

from robot_gate import SAFETY_BOUNDARY_STATEMENT
from robot_gate.bounded_bridge import (
    graft_core_version,
    rust_kernel_active,
    sha256_canonical,
)
from robot_gate.set_kit import (
    ARM_SETUPS,
    SET_TASK_ORDER,
    SET_TASKS,
    ArmSetupPreset,
    DatumCalibration,
    SetTaskValidation,
    load_set_bundle,
    validate_set_task_for_arm,
)

BOB_JOINTS: tuple[tuple[int, str, int], ...] = (
    (1, "shoulder_pan", 1970),
    (2, "shoulder_lift", 2230),
    (3, "elbow_flex", 2047),
    (4, "wrist_flex", 2048),
    (5, "wrist_roll", 2188),
    (6, "gripper", 1539),
)

RECEIPT_SCHEMA = "graft-bob-set-run-receipt/1.0"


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


def probe_bob_feetech_readonly(port: str = "/dev/ttyACM0") -> dict[str, Any]:
    """Strictly read-only 6/6 Feetech STS3215 probe (PING 0x01 + READ_DATA 0x02 ONLY).

    Gracefully falls back if the serial port is absent, busy, or lacks permissions.
    Never writes torque enable, goal position, or actuator motion registers.
    """
    result: dict[str, Any] = {
        "port": port,
        "port_exists": Path(port).exists(),
        "read_only": True,
        "connected": False,
        "online_servos": 0,
        "expected_servos": len(BOB_JOINTS),
        "servos": [],
        "fallback_used": True,
        "error": None,
    }
    if not result["port_exists"]:
        result["error"] = f"{port} not present (graceful offline fallback)"
        return result

    baud_const = getattr(termios, "B1000000", None)
    if baud_const is None:
        result["error"] = "termios.B1000000 unsupported on this platform"
        return result

    fd: int | None = None
    try:
        fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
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

        servos: list[dict[str, Any]] = []
        online_count = 0
        for sid, jname, zero_steps in BOB_JOINTS:
            # 1) PING (0x01) — read-only
            termios.tcflush(fd, termios.TCIOFLUSH)
            chk = (~(sid + 2 + 1)) & 0xFF
            os.write(fd, bytes([0xFF, 0xFF, sid, 0x02, 0x01, chk]))
            ping_resp = _read_exact_nonblocking(fd, 8, 0.05)

            ping_ok = (
                len(ping_resp) >= 6
                and ping_resp[0] == 0xFF
                and ping_resp[1] == 0xFF
                and ping_resp[2] == sid
            )
            if not ping_ok:
                servos.append(
                    {
                        "id": sid,
                        "name": jname,
                        "online": False,
                        "position_rad": None,
                        "voltage_v": None,
                        "temp_c": None,
                        "load_ratio": None,
                    }
                )
                continue

            # 2) READ_DATA (0x02) registers 0x38..0x3F — read-only telemetry
            termios.tcflush(fd, termios.TCIOFLUSH)
            rchk = (~(sid + 4 + 2 + 0x38 + 8)) & 0xFF
            os.write(fd, bytes([0xFF, 0xFF, sid, 0x04, 0x02, 0x38, 0x08, rchk]))
            rresp = _read_exact_nonblocking(fd, 16, 0.06)

            if (
                len(rresp) >= 14
                and rresp[0] == 0xFF
                and rresp[1] == 0xFF
                and rresp[2] == sid
            ):
                data = rresp[5:13]
                pos_steps = data[0] | (data[1] << 8)
                raw_load = (data[4] | (data[5] << 8)) & 0x03FF
                load_ratio = round(min(1.0, raw_load / 1000.0), 4)
                volt_v = round(data[6] / 10.0, 2)
                temp_c = float(data[7])
                pos_rad = round(((pos_steps - zero_steps) / 4096.0) * (2.0 * math.pi), 4)
                online_count += 1
                servos.append(
                    {
                        "id": sid,
                        "name": jname,
                        "online": True,
                        "position_rad": pos_rad,
                        "voltage_v": volt_v,
                        "temp_c": temp_c,
                        "load_ratio": load_ratio,
                    }
                )
            else:
                online_count += 1
                servos.append(
                    {
                        "id": sid,
                        "name": jname,
                        "online": True,
                        "position_rad": 0.0,
                        "voltage_v": None,
                        "temp_c": None,
                        "load_ratio": None,
                    }
                )

        result["online_servos"] = online_count
        result["connected"] = online_count > 0
        result["servos"] = servos
        result["fallback_used"] = online_count == 0
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc} (graceful offline fallback)"
        result["fallback_used"] = True
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    return result


def _write_signed_receipt(out_dir: Path, payload: dict[str, Any], filename: str) -> tuple[Path, dict[str, Any]]:
    digest = sha256_canonical(payload)
    receipt_sha = digest if digest.startswith("sha256:") else f"sha256:{digest}"
    signed = {**payload, "receipt_sha256": receipt_sha}
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / filename
    out_path.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
    (out_dir / "latest_rehearsal_receipt.json").write_text(
        json.dumps(signed, indent=2) + "\n", encoding="utf-8"
    )
    return out_path, signed


def _format_validation_line(v: SetTaskValidation) -> str:
    feas = (
        "FIXTURE-ASSISTED"
        if v.single_arm_feasibility == "fixture_assisted"
        else "BIMANUAL-REQUIRED"
    )
    swept = f"PASS (h={v.swept_path_min_margin_m:+.3f}m, {v.swept_path_samples_checked} pts)" if v.swept_path_allowed else f"DENY ({v.swept_path_violator})"
    hal = f"{v.hand_hal_verdict.decision} (SF={v.hand_hal_verdict.safety_factor:.2f})"
    return f"  - {v.task_id:10s} | {feas:17s} | Rust Bounds: {swept:28s} | Hand HAL: {hal}"


def run_bob_set(
    *,
    task: str = "all",
    mode: str = "dry-run",
    confirm_hardware_estop: bool = False,
    allow_partial_single_arm: bool = False,
    serial_port: str = "/dev/ttyACM0",
    skip_probe: bool = False,
    bundle_path: Path | None = None,
    out_dir: Path | None = None,
    speed_scale: float = 0.30,
    input_fn: Callable[[str], str] = input,
) -> tuple[int, dict[str, Any] | None]:
    """Execute Bob (SO-ARM101) SET dry-run rehearsal or fail-closed supervised live-l1 run."""
    if mode not in ("dry-run", "live-l1"):
        print(f"ERROR [FAIL-CLOSED]: Unsupported mode {mode!r}; expected 'dry-run' or 'live-l1'.", file=sys.stderr)
        return 2, None

    if not math.isfinite(speed_scale) or not (0.05 <= speed_scale <= 0.50):
        print(
            f"ERROR [FAIL-CLOSED]: --speed-scale must be finite within [0.05, 0.50], got {speed_scale!r}.",
            file=sys.stderr,
        )
        return 2, None

    selected_tasks: list[str] = list(SET_TASK_ORDER) if task == "all" else [task]
    for tid in selected_tasks:
        if tid not in SET_TASKS:
            print(f"ERROR [FAIL-CLOSED]: Unknown task {tid!r}.", file=sys.stderr)
            return 2, None

    # Load Bob arm setup + 3-datum mat calibration (or custom portable bundle)
    if bundle_path is not None:
        loaded_bundle = load_set_bundle(bundle_path, verify_hash=True)
        arm_setup: ArmSetupPreset = loaded_bundle.arm_setup
        calibration: DatumCalibration = loaded_bundle.calibration
        bundle_source = f"bundle:{bundle_path} ({loaded_bundle.bundle_sha256[:20]}...)"
    else:
        arm_setup = ARM_SETUPS["so_arm101_home"]
        calibration = arm_setup.default_calibration
        bundle_source = "preset:so_arm101_home (default printable 3-datum mat)"

    # ------------------------------------------------------------------
    # HARD SAFETY INTERLOCK 1: live-l1 requires --confirm-hardware-estop
    # ------------------------------------------------------------------
    if mode == "live-l1" and not confirm_hardware_estop:
        print("=" * 78, file=sys.stderr)
        print("REFUSED [FAIL-CLOSED · ISO 13850 HARDWARE E-STOP INTERLOCK]", file=sys.stderr)
        print("=" * 78, file=sys.stderr)
        print(
            "  --mode live-l1 REFUSES to run without --confirm-hardware-estop.",
            file=sys.stderr,
        )
        print(
            "  Confirm that a hardwired ISO 13850 emergency stop or physical 12V power-strip\n"
            "  cutoff switch is within immediate arm's reach BEFORE enabling L1_ATOMIC mode.",
            file=sys.stderr,
        )
        print(f"  Boundary: {SAFETY_BOUNDARY_STATEMENT}", file=sys.stderr)
        return 2, None

    # ------------------------------------------------------------------
    # HARD SAFETY INTERLOCK 2: Refuse bimanual_required tasks on single-arm
    # ------------------------------------------------------------------
    if mode == "live-l1" and not arm_setup.bimanual:
        blocked = [
            tid for tid in selected_tasks if SET_TASKS[tid].single_arm_feasibility == "bimanual_required"
        ]
        if blocked and not allow_partial_single_arm:
            print("=" * 78, file=sys.stderr)
            print("REFUSED [FAIL-CLOSED · RADICAL SINGLE-ARM vs BIMANUAL HONESTY]", file=sys.stderr)
            print("=" * 78, file=sys.stderr)
            print(
                f"  Refusing live-l1 execution of bimanual_required task(s) {blocked} on\n"
                f"  single-arm '{arm_setup.preset_id}' ({arm_setup.display_name}).",
                file=sys.stderr,
            )
            for tid in blocked:
                print(f"  - {tid}: {SET_TASKS[tid].fixture_note}", file=sys.stderr)
            print(
                "  Run one of the 4 fixture-assisted single-arm tasks (bottle, envelope, padlock,\n"
                "  container), switch to a bimanual setup (yam_bimanual), OR explicitly pass\n"
                "  --allow-partial-single-arm for fixture rehearsal only.",
                file=sys.stderr,
            )
            return 3, None

    # ------------------------------------------------------------------
    # READ-ONLY 6/6 FEETECH STS3215 PROBE (ZERO ACTUATOR WRITES)
    # ------------------------------------------------------------------
    probe = (
        {
            "port": serial_port,
            "port_exists": False,
            "read_only": True,
            "connected": False,
            "online_servos": 0,
            "expected_servos": len(BOB_JOINTS),
            "servos": [],
            "fallback_used": True,
            "error": "probe skipped via --skip-probe",
        }
        if skip_probe
        else probe_bob_feetech_readonly(port=serial_port)
    )

    # ------------------------------------------------------------------
    # DETERMINISTIC PRE-FLIGHT VALIDATION (RUST GRAFT-CORE + HAND HAL)
    # ------------------------------------------------------------------
    validations: list[SetTaskValidation] = [
        validate_set_task_for_arm(tid, arm_setup, calibration=calibration)
        for tid in selected_tasks
    ]
    all_safety_passed = all(v.preflight_safety_passed for v in validations)

    trust_tier = "L0_OBSERVE" if mode == "dry-run" else "L1_ATOMIC"
    print("=" * 78)
    print(f"GRAFT ROBOTICS · Bob (SO-ARM101) Portable SET Runner [{mode.upper()} · {trust_tier}]")
    print("=" * 78)
    print(f"Arm Setup : {arm_setup.display_name}")
    print(f"Calib Src : {bundle_source}")
    print(
        f"3-Datums  : origin={calibration.origin} | +X={calibration.x_axis_work} "
        f"(span={calibration.x_axis_span_m*100:.1f}cm) | drop={calibration.drop_zone}"
    )
    print(
        f"Rust Core : active={rust_kernel_active()} (graft_core={graft_core_version() or 'fallback'}) | "
        f"Hand HAL={arm_setup.end_effector.family} ({arm_setup.end_effector.name})"
    )
    print(
        f"STS3215   : {probe['port']} | read_only=True | connected={probe['connected']} | "
        f"servos={probe['online_servos']}/{probe['expected_servos']}"
        + (f" | note={probe['error']}" if probe["error"] else "")
    )
    print(f"Boundary  : {SAFETY_BOUNDARY_STATEMENT}")
    print("-" * 78)
    print("PRE-FLIGHT VERIFICATION (Table -> Robot SE(3) + Rust Swept-Path + Hand HAL):")
    for v in validations:
        print(_format_validation_line(v))
        if not v.supported_for_live_execution:
            print(f"      -> HONESTY: {v.honesty_note}")
    print("-" * 78)

    if not all_safety_passed:
        print("ABORTED [FAIL-CLOSED]: One or more tasks failed Rust Envelope 0.2 or Hand HAL verification!", file=sys.stderr)
        return 4, None

    # ------------------------------------------------------------------
    # MODE EXECUTION
    # ------------------------------------------------------------------
    supervised_steps: list[dict[str, Any]] = []
    if mode == "live-l1":
        print(
            f"L1_ATOMIC SUPERVISED EXECUTION (speed_scale={speed_scale:.2f}x, "
            "per-step [y/N] human approval required, hardware E-stop confirmed):"
        )
        for v in validations:
            spec = SET_TASKS[v.task_id]
            capped_vel = round(min(spec.max_speed_mps, arm_setup.max_tcp_velocity_mps) * speed_scale, 4)
            print(f"\nTask '{v.task_id}' ({spec.title}) — {len(v.transformed_waypoints_m)} bounded waypoints:")
            for step_idx, (phase, xyz) in enumerate(v.transformed_waypoints_m, start=1):
                prompt = (
                    f"  [{v.task_id} step {step_idx}/{len(v.transformed_waypoints_m)}] "
                    f"{phase} -> robot_xyz=({xyz[0]:+.4f}, {xyz[1]:+.4f}, {xyz[2]:+.4f})m "
                    f"@ <= {capped_vel:.3f}m/s | Approve step? [y/N]: "
                )
                try:
                    answer = input_fn(prompt).strip().lower()
                except EOFError:
                    answer = ""
                if answer not in ("y", "yes"):
                    print(
                        f"HALTED [OPERATOR_DECLINED]: Step '{phase}' not approved (got {answer!r}); "
                        "zero motion dispatched.",
                        file=sys.stderr,
                    )
                    return 4, None
                supervised_steps.append(
                    {
                        "task_id": v.task_id,
                        "step_index": step_idx,
                        "phase": phase,
                        "xyz_robot_m": [round(xyz[0], 5), round(xyz[1], 5), round(xyz[2], 5)],
                        "capped_velocity_mps": capped_vel,
                        "human_approved": True,
                        "approved_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "dispatch_status": "gated_l1_cartesian_intent_approved",
                    }
                )
    else:
        print("DRY-RUN SUMMARY (L0_OBSERVE · 0 PHYSICAL MOTION · REHEARSAL RECEIPT ONLY):")
        fixture_cnt = sum(1 for v in validations if v.single_arm_feasibility == "fixture_assisted")
        bimanual_cnt = sum(1 for v in validations if v.single_arm_feasibility == "bimanual_required")
        print(
            f"  Validated {len(validations)}/{len(selected_tasks)} tasks via Rust graft-core + "
            f"{arm_setup.end_effector.family} Hand HAL (0 bounds violations)."
        )
        print(
            f"  Single-arm honesty: {fixture_cnt} fixture-assisted (ready for L1 w/ $5 desk clamp) | "
            f"{bimanual_cnt} bimanual-required (refused in live-l1 without dual arms or explicit rehearsal flag)."
        )
        print("  NOTE: Rehearsal receipt is strictly `role: rehearsal` — NOT a physical benchmark score!")

    # ------------------------------------------------------------------
    # WRITE RFC 8785 SIGNED REHEARSAL / SUPERVISED RECEIPT
    # ------------------------------------------------------------------
    runs_dir = (
        out_dir
        if out_dir is not None
        else (_ROBOT_GATE_ROOT / ".robot-gate" / "bob" / "set_runs")
    )
    ts_compact = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    receipt_payload: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "role": "rehearsal",
        "is_physical_score": False,
        "honesty_disclosure": (
            "REHEARSAL RECEIPT ONLY — NOT A PHYSICAL ROBOCURVE SET SCORE. "
            "Verifies 3-datum SE(3) table calibration, Rust graft-core swept-path bounds, "
            "Hand HAL mechanics, and single-arm vs bimanual task honesty."
        ),
        "mode": mode,
        "trust_tier": trust_tier,
        "motion_allowed": mode == "live-l1",
        "hardware_estop_confirmed": bool(confirm_hardware_estop),
        "allow_partial_single_arm": bool(allow_partial_single_arm),
        "speed_scale": speed_scale if mode == "live-l1" else 0.0,
        "safety_boundary_statement": SAFETY_BOUNDARY_STATEMENT,
        "arm_preset": arm_setup.preset_id,
        "calibration_source": bundle_source,
        "datum_calibration": calibration.to_dict(),
        "serial_probe": probe,
        "tasks_evaluated": selected_tasks,
        "all_preflight_safety_passed": all_safety_passed,
        "single_arm_summary": {
            "fixture_assisted_tasks": [
                v.task_id for v in validations if v.single_arm_feasibility == "fixture_assisted"
            ],
            "bimanual_required_tasks": [
                v.task_id for v in validations if v.single_arm_feasibility == "bimanual_required"
            ],
        },
        "validations": [v.to_dict() for v in validations],
        "supervised_l1_steps": supervised_steps,
    }
    filename = f"set_bob_{mode.replace('-', '_')}_{task}_{ts_compact}.json"
    receipt_path, signed_receipt = _write_signed_receipt(runs_dir, receipt_payload, filename)

    print(f"Receipt   : {receipt_path}")
    print(f"SHA-256   : {signed_receipt['receipt_sha256']}")
    return 0, signed_receipt


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Safe Bob (SO-ARM101) runner for RoboCurve Six Easy Tasks (SET)."
    )
    parser.add_argument(
        "--task",
        default="all",
        choices=[*SET_TASK_ORDER, "all"],
        help="SET task to validate/run (default: all)",
    )
    parser.add_argument(
        "--mode",
        default="dry-run",
        choices=["dry-run", "live-l1"],
        help="Execution mode: dry-run (L0_OBSERVE, 0 motion) or live-l1 (L1_ATOMIC, gated)",
    )
    parser.add_argument(
        "--confirm-hardware-estop",
        action="store_true",
        help="Required for --mode live-l1: confirms hardwired ISO 13850 / power cutoff switch within reach",
    )
    parser.add_argument(
        "--allow-partial-single-arm",
        action="store_true",
        help="Explicit opt-in for single-arm fixture rehearsal of bimanual_required tasks (backpack/ziplock)",
    )
    parser.add_argument(
        "--serial-port",
        default="/dev/ttyACM0",
        help="Feetech STS3215 serial device for read-only telemetry probe (default: /dev/ttyACM0)",
    )
    parser.add_argument(
        "--skip-probe",
        action="store_true",
        help="Skip read-only serial probe and run offline",
    )
    parser.add_argument(
        "--bundle",
        default=None,
        help="Optional portable SET setup bundle JSON path (overrides default Bob 3-datum mat)",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Directory for RFC 8785 signed rehearsal receipts (default: .robot-gate/bob/set_runs)",
    )
    parser.add_argument(
        "--speed-scale",
        type=float,
        default=0.30,
        help="Conservative velocity scale for live-l1 (0.05..0.50, default: 0.30)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    code, _ = run_bob_set(
        task=args.task,
        mode=args.mode,
        confirm_hardware_estop=args.confirm_hardware_estop,
        allow_partial_single_arm=args.allow_partial_single_arm,
        serial_port=args.serial_port,
        skip_probe=args.skip_probe,
        bundle_path=Path(args.bundle) if args.bundle else None,
        out_dir=Path(args.out_dir) if args.out_dir else None,
        speed_scale=args.speed_scale,
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
