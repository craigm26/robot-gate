"""CLI entry point for `robot-gate`.

Commands:
  robot-gate init            Scaffold ROBOT.md, gate.yaml, optional signing keys (ML-DSA-65 + Ed25519), and baseline profile
  robot-gate connect         Generate MCP/ROS 2 client integration kit (connect-graft.sh, AI client config, ROBOT.md, FIRST_PROMPT.md)
  robot-gate onboard         Guided offline self-serve onboarding wizard (6 personas incl. ros2, ROBOT.md v1.1, L0 self-test)
  robot-gate demo            1-command local demo (Graft Cell Console or `--ros2` zero-ROS-install ROS 2 + compliance demo)
  robot-gate set             L0_OBSERVE (nothing moves) RoboCurve Six Easy Tasks (SET) verification & portable bundle export
  robot-gate plan            Deterministic Shop Swarm & CapEx ROI planner (20-asset catalog, bottleneck & payback)
  robot-gate snapshot        Capture measured hardware telemetry (and optionally patch MuJoCo MJCF)
  robot-gate check           Run 4-stage deterministic gate ("0 wrong moves") and sign gate_receipt.json
  robot-gate why             Explain the latest gate receipt, failing stages, and changed files
  robot-gate verify-audit    Offline cryptographic verification of SHA-256 audit_log.jsonl
  robot-gate install-hook    Install local git pre-commit hook (runs `robot-gate check --sim-only` locally)
  robot-gate install-systemd Generate a clean parameterized systemd unit file for on-robot deployment
  robot-gate serve           Start the offline on-robot FastAPI harness & Graft Cell Console with hard receipt latch
  robot-gate ros2-bridge     Generate ROS 2 launch bundles or run the ROS 2 pre-flight boundary interceptor node
  robot-gate interop         Inspect multi-robot delegation & zone leases or offline-verify dual-signed causal chains
  robot-gate sensors         Inspect Universal Dual-Projection Sensor Fabric or propose signed ROBOT.md sensors: stanzas
  robot-gate registry        Offline Physical-AI Hazard & Boundary Signature Registry (`list`, `check`, `export-anon`, `sync`, `submit-anon`)
  robot-gate passport        Verify a signed cell passport or 10-year lineage chain (`verify`, `verify-chain`, `log`, `handover`)
  robot-gate compliance-pack Generate or offline-verify ISO 10218:2025 & EU 2023/1230 compliance dossiers
  robot-gate handover        1-command offline handover wizard (init, foreseen, change check, EU 2023/1230 pack, passport, buyer guide)
  robot-gate vault           Opt-in Hosted Fleet Receipt Vault sync (`push` / `status`; zero phone-home without key)
  robot-gate phone           The phone link: HTTPS for paired phones (`on`, `off`, `status`, `pair`, `remove`, `serve`)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shlex
import stat
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from dataclasses import replace
from pathlib import Path
from typing import Any

import yaml

from .constants import (
    DEFAULT_CONSOLE_PORT,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_PORT,
    DEFAULT_WATCHDOG_PORT,
    DOCS_DENY_CODE_BASE_URL,
)


def _c(text: str, code: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def _server_extra_available() -> bool:
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
    except ImportError:
        return False
    return True


SERVER_EXTRA_HINT = (
    "The local console needs a few extra packages. Run it with:\n"
    '  uvx --from "robot-gate[server]" robot-gate serve --dir {dir} --open\n'
    '(or install them once: uv tool install "robot-gate[server]")'
)


def _print_next_actions_footer(root: Path | str | None = None) -> None:
    """Print guided 3-step next-actions footer (strictly suppressed under --json)."""
    root_str = str(root) if root is not None else "."
    print("\nNext steps:")
    print(f'  1. Open the local console:  uvx --from "robot-gate[server]" robot-gate serve --dir "{root_str}" --open')
    print("  2. Connect an AI client:    uvx robot-gate connect --client claude --robot ur5e --env industrial")
    print("  3. Keep records online (free account, 2 robots): https://graftrobotics.ai/login/?signup=1")
    print("  See a sample fleet: https://graftrobotics.ai/vault/?demo=1 · Check a passport: https://graftrobotics.ai/compliance/#verify")
    print(
        "  Nothing leaves this computer unless you set GRAFT_VAULT_API_KEY. "
        "Keep your hardwired ISO 13850 E-stop: this is software with no PL/SIL rating."
    )


def _render_ros2_demo_workspace_map() -> list[str]:
    """Return a compact 7-line Unicode top-down UR5e workspace & gate trace diagram."""
    ok_mark = _c("✓", "32;1")
    deny_mark = _c("✗", "31;1")
    return [
        "  Top-Down UR5e Workspace (X[-0.75,+0.75]m × Y[-0.65,+0.65]m):",
        "    ┌──────────────────────────────────┐  Legend:",
        "    │░░░░░│                      │     │  ░░ operator_front_aisle (keep-out)",
        f"    │░░░░░│           {ok_mark}          │██{deny_mark}██│  ██ cnc_spindle_head (keep-out)",
        "    │░░░░░│      (0.10, 0.00)    │█████│  ✓ nominal ALLOW (L1, h > 0)",
        "    │░░░░░│                      │     │  ✗ spindle DENY (KEEPOUT_VIOLATION)",
        "    └──────────────────────────────────┘  X: -0.75m ─────────────── +0.75m",
    ]


def _schedule_browser_open(host: str, port: int, delay_s: float = 0.6) -> threading.Timer:
    """Open local Graft Cell Console in the default browser shortly after server bind."""
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = f"http://{display_host}:{int(port)}/"
    timer = threading.Timer(delay_s, webbrowser.open, args=(url,))
    timer.daemon = True
    timer.start()
    return timer

from . import SAFETY_BOUNDARY_STATEMENT, __version__, microduck_facts
from .audit import repair_torn_audit_lines, scan_audit_lines, verify_audit_chain
from .bounded_bridge import (
    build_envelope_doc,
    rust_kernel_active,
    sign_envelope_doc,
    validate_envelope_doc,
    verify_bounded_report_dir,
)
from .compliance_pack import (
    DEFAULT_ZIP_FILENAME,
    explain_incomplete_controls,
    generate_compliance_pack,
    overall_status_label,
    verify_compliance_pack,
)
from .device_discovery import discover_environment_devices
from .changes import list_records as _list_change_records
from .changes import DecisionError, decide, load_foreseen, record_change, verify_change_log
from .gate import resolve_key_file
from .pqsig import (
    describe as describe_profile,
    generate_keypair_files,
    generate_signing_key,
    load_public_keys,
    load_signing_key,
    write_key_files,
)
from .changes import capture_state as _capture_change_state
from .changes import status as _change_status
from . import foreseen as _foreseen
from .gate import (
    CHECK_LOCK_REL,
    CheckBusy,
    CheckLockUnavailable,
    GateConfig,
    GateReceipt,
    _resolve_signing_key_path,
    check_lock_busy,
    run_gate_check,
    serving_gate_info,
    verify_cell_workspace,
)
from .oss_stack import (
    build_integrations_config,
    format_oss_stack_text,
    inspect_oss_stack,
    normalize_integrations,
)
from .passport import _normalize_domain as _normalize_signer_domain
from .passport import (
    PASSPORT_FILENAME,
    PASSPORT_LINEAGE_REL_PATH,
    PASSPORT_LOG_API,
    VERIFY_OFFLINE_FILENAME,
    SIGNERS_API,
    build_signer_file,
    key_valid_at,
    load_passport_lineage,
    lookup_passport_in_log,
    PASSPORTS_API,
    publish_passport,
    unpublish_passport,
    lookup_signer,
    register_signer_domain,
    render_verify_offline_card,
    submit_lineage_to_log,
    submit_passport_to_log,
    verify_cell_passport,
    verify_passport_lineage,
)
from .hazard_registry import (
    ISO_13850_HAZARD_BOUNDARY,
    HazardRegistry,
    anonymize_incident_to_advisory,
    audit_cell_against_registry,
)
from .interop import (
    DEFAULT_TRUSTED_PEER_ACTIONS,
    ISO_13850_INTEROP_SAFETY_BOUNDARY,
    TRUSTED_PEERS_FILENAME,
    VALID_PEER_ROLES,
    ZoneLeaseManager,
    load_trusted_peers_file,
    parse_trusted_peer,
    upsert_trusted_peer_file,
    verify_causal_chain,
)
from .ros2_adapter import (
    ROS2BoundaryGate,
    ROS2GateNode,
    generate_ros2_launch_bundle,
    load_ros2_gate_config_from_params,
    rclpy_available,
    run_ros2_gate_node,
)
from .sensor_fabric import (
    ISO_13850_SAFETY_BOUNDARY as SENSOR_FABRIC_ISO_13850_BOUNDARY,
    VALID_CRITICALITIES,
    VALID_MODALITIES,
    SensorFabric,
    SensorSpec,
    propose_robot_md_stanza,
)
from .cra_sbom import (
    generate_cyclonedx_sbom,
    generate_openvex_doc,
    generate_spdx_sbom,
    run_cra_hardening_check,
)
from .digital_instructions import generate_digital_instructions
from .eu_compliance import (
    EU_PROFILE_NAME,
    HARDWARE_BOUNDARY_FILENAME,
    SUPPORTED_PACK_LANGUAGES,
    build_hardware_safety_boundary_template,
    find_hardware_boundary_placeholders,
    load_hardware_safety_boundary,
)
from .eu_shadow import generate_eu_shadow_report
from .pld_evidence import export_pld_evidence_bundle, verify_pld_evidence_bundle
from .spoc import (
    VALID_SPOC_HOLDERS,
    check_spoc_authority,
    claim_spoc_lease,
    load_spoc_lease,
    release_spoc_lease,
)
from .trust import TrustLadder, TrustLevel
from .vault_client import (
    fetch_vault_status,
    push_change_chain_to_vault,
    push_change_to_vault,
    push_receipt_to_vault,
)
from .onboard import (
    AI_TIER_CHOICES,
    HAND_FAMILY_CHOICES,
    MODE_CHOICES,
    PERSONA_CHOICES,
    build_end_effector_dict,
    run_onboard_cli,
)
from .skillpacks import SKILL_PACK_CATALOG, install_skill_pack, list_skill_packs
from .set_kit import (
    ARM_SETUPS,
    SET_TASK_ORDER,
    export_set_bundle,
    resolve_arm_setup,
    validate_all_tasks_for_arm,
    validate_set_task_for_arm,
)
from .shop_swarm import (
    ISO_13850_SAFETY_BOUNDARY,
    PLANNING_ESTIMATE_DISCLOSURE,
    SHOP_CATALOG,
    ShopParams,
    ShopProfitabilityPlanner,
    create_default_shop_swarm,
)
from .manifest import (
    PRESET_EMBODIMENTS,
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from .telemetry import (
    SOArm101LiveProvider,
    StaticBaselineProvider,
    patch_mjcf_with_measured_profile,
)


def _adopt_existing_manifest(
    root: Path, manifest_path: Path, gate_yaml: Path, args: argparse.Namespace
) -> int:
    """Add robot-gate to a folder that already has a ROBOT.md (for example from `robot-md init`).

    The ROBOT.md is read as-is and never rewritten unless --sign is passed.
    """
    if gate_yaml.exists():
        req_gateway = bool(getattr(args, "with_gateway", False))
        req_robot_md = bool(getattr(args, "with_robot_md", False))
        req_rcan = bool(getattr(args, "with_rcan", False))
        req_rrf_url = (getattr(args, "rrf_url", None) or "").strip() or None
        req_hal = bool(getattr(args, "with_hal", False))
        req_cell_memory = bool(getattr(args, "with_cell_memory", False))
        req_local_vlm = bool(getattr(args, "with_local_vlm", False))
        req_micro_head = bool(getattr(args, "with_micro_head", False))
        has_opt_in_request = any(
            (
                req_gateway,
                req_robot_md,
                req_rcan,
                bool(req_rrf_url),
                req_hal,
                req_cell_memory,
                req_local_vlm,
                req_micro_head,
            )
        )

        if not has_opt_in_request:
            print(f"{root} is already set up for robot-gate (gate.yaml exists).")
            print(f"Next: robot-gate check --dir {root} --sim-only")
            return 0

        # Preserve all existing gate.yaml keys/settings while enabling requested opt-in integrations
        try:
            GateConfig.load(gate_yaml)
            raw_existing = yaml.safe_load(gate_yaml.read_text(encoding="utf-8")) or {}
            if not isinstance(raw_existing, dict):
                raise ValueError(f"{gate_yaml} must contain a YAML mapping")
        except Exception as exc:  # noqa: BLE001
            print(f"error: could not read {gate_yaml}: {exc}", file=sys.stderr)
            return 2

        merged = normalize_integrations(raw_existing.get("integrations"))
        enabled_now: list[str] = []
        if req_gateway:
            merged["robot_md_gateway"]["enabled"] = True
            enabled_now.append("robot_md_gateway")
        if req_robot_md:
            merged["robot_md"]["enabled"] = True
            enabled_now.append("robot_md")
        if req_rcan:
            merged["rcan"]["enabled"] = True
            enabled_now.append("rcan")
        if req_rrf_url:
            merged["rrf"]["enabled"] = True
            merged["rrf"]["url"] = req_rrf_url
            enabled_now.append(f"rrf ({req_rrf_url})")
        if req_hal:
            merged["castor_hal"]["enabled"] = True
            enabled_now.append("castor_hal")
        if req_cell_memory:
            merged["cell_memory"]["enabled"] = True
            enabled_now.append("cell_memory")
        if req_local_vlm:
            merged["local_vlm"]["enabled"] = True
            enabled_now.append("local_vlm")
        if req_micro_head:
            merged["micro_head"]["enabled"] = True
            enabled_now.append("micro_head")

        raw_existing["integrations"] = merged
        gate_yaml.write_text(yaml.safe_dump(raw_existing, sort_keys=False), encoding="utf-8")
        print(f"Updated opt-in integrations in existing {gate_yaml}: {', '.join(enabled_now)}")
        print(f"Next: robot-gate stack --dir {root}")
        return 0
    try:
        manifest = load_manifest(manifest_path)
    except Exception as exc:  # noqa: BLE001 - report any parse problem plainly
        print(f"error: could not read {manifest_path}: {exc}", file=sys.stderr)
        print("Pass --force to replace it with a robot-gate preset.", file=sys.stderr)
        return 2
    names = list(manifest.embodiments)
    if not names:
        print(
            f"error: {manifest_path} has no robot workspace robot-gate can check "
            "(it needs physics.workspace.bounds_mm, as `robot-md init` writes).",
            file=sys.stderr,
        )
        print("Pass --force to replace it with a robot-gate preset.", file=sys.stderr)
        return 2
    integrations = build_integrations_config(
        with_gateway=bool(getattr(args, "with_gateway", False)),
        with_robot_md=bool(getattr(args, "with_robot_md", False)),
        with_rcan=bool(getattr(args, "with_rcan", False)),
        rrf_url=getattr(args, "rrf_url", None),
        with_hal=bool(getattr(args, "with_hal", False)),
        with_cell_memory=bool(getattr(args, "with_cell_memory", False)),
        with_local_vlm=bool(getattr(args, "with_local_vlm", False)),
        with_micro_head=bool(getattr(args, "with_micro_head", False)),
    )
    cfg = GateConfig(
        embodiment=names[0],
        require_signed_manifest=bool(args.sign),
        signing_kid=args.kid,
        integrations=integrations,
    )
    if args.sign:
        priv = root / cfg.private_key_path  # type: ignore[operator]
        pub = root / cfg.public_key_path  # type: ignore[operator]
        generate_ed25519_keypair(priv, pub)
        _init_sign_manifest(root, manifest_path, priv, cfg.signing_kid)
        # Initialize default fail-closed L0_OBSERVE trust ladder ledger
        trust_path = root / ".robot-gate" / "trust_ladder.json"
        if not trust_path.is_file():
            TrustLadder(state_path=trust_path).get(cfg.embodiment)
    cfg.save(gate_yaml)
    emb = manifest.get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)

    _close_state_dir(root)
    print(f"Using the existing {manifest_path.name} in {root}")
    print(f"  Robot:        {emb.name} ({emb.dof}-DoF)")
    print(f"  Manifest:     {'signed with a new key (ML-DSA-65 + Ed25519)' if args.sign else 'unchanged'}")
    print(f"  Config:       {gate_yaml}")
    print(f"\nNext: robot-gate check --dir {root} --sim-only")
    _print_next_actions_footer(root)
    return 0


def _init_write_manifest(root: Path, manifest_path: Path, text: str) -> None:
    """Write ROBOT.md in one replace, under the manifest lock every writer of it holds."""
    from .gate import atomic_write_text
    from .golive import manifest_lock

    with manifest_lock(root):
        atomic_write_text(manifest_path, text)


def _init_sign_manifest(root: Path, manifest_path: Path, priv: Path, kid: str, *, text: str | None = None) -> None:
    """Sign ROBOT.md (``text``, or the file as it is) with the new cell key, in memory, and
    write it in one replace, all under the manifest lock."""
    from .gate import atomic_write_text
    from .golive import manifest_lock, sign_manifest_text

    with manifest_lock(root):
        body = manifest_path.read_text(encoding="utf-8") if text is None else text
        atomic_write_text(manifest_path, sign_manifest_text(body, priv, kid))


def _close_state_dir(root: Path) -> None:
    """Take group and other write off ``<cell>/.robot-gate`` (only ever removes bits), so the
    phone commands do not stop at a folder ``init`` itself left open under a 002 umask."""
    state = root / ".robot-gate"
    try:
        st = state.lstat()
    except OSError:
        return
    if stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) & 0o022:
        try:
            os.chmod(state, stat.S_IMODE(st.st_mode) & ~0o022)
        except OSError:
            pass


def _cmd_init(args: argparse.Namespace) -> int:
    from .golive import ManifestBusy, ManifestLockLink

    try:
        return _cmd_init_locked(args)
    except ManifestBusy:
        print("error: another program is changing ROBOT.md now (it holds the manifest lock). Run init again.",
              file=sys.stderr)
        return 2
    except ManifestLockLink:
        print("error: .robot-gate/manifest.lock is a symbolic link. Replace it with a plain file, then run init again.",
              file=sys.stderr)
        return 2


def _cmd_init_locked(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    manifest_path = root / "ROBOT.md"
    gate_yaml = root / "gate.yaml"
    requested = getattr(args, "sign", None)

    if args.force and serving_gate_info(root) is not None:
        # --force replaces ROBOT.md and the cell key. Never under a gate that serves the cell.
        print(
            f"error: a gate serves {root} now (it holds {root / SERVE_LOCK_REL}), so init --force replaced "
            "nothing. Stop that gate first, then run init again.",
            file=sys.stderr,
        )
        return 2
    if manifest_path.exists() and not args.force:
        # An existing ROBOT.md is never rewritten unless --sign is given.
        args.sign = bool(requested)
        return _adopt_existing_manifest(root, manifest_path, gate_yaml, args)
    # A new cell is signed unless --no-sign.
    args.sign = True if requested is None else bool(requested)

    preset_text = render_preset_manifest(args.preset, organization=args.org)
    integrations = build_integrations_config(
        with_gateway=bool(getattr(args, "with_gateway", False)),
        with_robot_md=bool(getattr(args, "with_robot_md", False)),
        with_rcan=bool(getattr(args, "with_rcan", False)),
        rrf_url=getattr(args, "rrf_url", None),
        with_hal=bool(getattr(args, "with_hal", False)),
        with_cell_memory=bool(getattr(args, "with_cell_memory", False)),
        with_local_vlm=bool(getattr(args, "with_local_vlm", False)),
        with_micro_head=bool(getattr(args, "with_micro_head", False)),
    )
    cfg = GateConfig(
        embodiment=args.preset.replace("-", "_"),
        require_signed_manifest=bool(args.sign),
        signing_kid=args.kid,
        integrations=integrations,
    )
    if args.sign:
        priv = root / cfg.private_key_path  # type: ignore[operator]
        pub = root / cfg.public_key_path  # type: ignore[operator]
        generate_ed25519_keypair(priv, pub)
        _init_sign_manifest(root, manifest_path, priv, cfg.signing_kid, text=preset_text)
        # Initialize default fail-closed L0_OBSERVE trust ladder ledger
        trust_path = root / ".robot-gate" / "trust_ladder.json"
        if not trust_path.is_file():
            TrustLadder(state_path=trust_path).get(cfg.embodiment)
    else:
        _init_write_manifest(root, manifest_path, preset_text)
    cfg.save(gate_yaml)

    # Also capture an initial offline baseline snapshot so `robot-gate check --sim-only` works immediately
    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment(cfg.embodiment)
    snap = StaticBaselineProvider().read_snapshot(emb)
    snap.save(root / cfg.hardware_profile_path)

    _close_state_dir(root)
    print(f"Initialized robot-gate workspace in {root}")
    print(f"  Preset:       {args.preset} ({emb.dof}-DoF)")
    print(f"  Manifest:     {manifest_path} ({'signed, ML-DSA-65 + Ed25519' if args.sign else 'unsigned'})")
    if not args.sign:
        print(
            "  Note:         Unsigned (--no-sign). Pairing a phone and real moves need a signed ROBOT.md: "
            f"run robot-gate init --dir {root} --force to start again signed."
        )
    print(f"  Config:       {gate_yaml}")
    print(f"  Baseline:     {root / cfg.hardware_profile_path} (a placeholder; go-live records the real rest pose)")
    print("  Keep your hardwired ISO 13850 E-stop: this is software with no PL/SIL rating.")
    print(f"Next: robot-gate install-systemd --user-unit --dir {shlex.quote(str(root))} --now")
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    cfg = GateConfig.load(root / "gate.yaml")
    manifest = load_manifest(root / cfg.manifest_path)
    emb = manifest.get_embodiment(cfg.embodiment)

    if args.live:
        rc = _prepare_live_probe(args)
        if rc is not None:
            return rc
        provider = SOArm101LiveProvider(root / cfg.manifest_path, port=args.port, baud=args.baud)
    else:
        provider = StaticBaselineProvider()

    snap = provider.read_snapshot(emb)
    out_path = root / cfg.hardware_profile_path
    snap.save(out_path)
    print(f"Saved hardware snapshot ({snap.source}) -> {out_path} ({len(snap.actuators)} actuators)")

    if args.mjcf_in:
        mjcf_in = Path(args.mjcf_in)
        mjcf_out = Path(args.mjcf_out) if args.mjcf_out else mjcf_in.with_suffix(".measured.xml")
        count = patch_mjcf_with_measured_profile(mjcf_in, snap, mjcf_out)
        print(f"Patched {count} MuJoCo joints with measured damping/friction -> {mjcf_out}")
    return 0


_KNOWN_REASON_CODE_RE = re.compile(
    r"\b("
    r"KEEPOUT_VIOLATION|WORKSPACE_VIOLATION|NON_FINITE_COMMAND|"
    r"TWIST_LINEAR_VELOCITY_EXCEEDED|TWIST_ANGULAR_VELOCITY_EXCEEDED|"
    r"FORCE_LIMIT_EXCEEDED|VELOCITY_LIMIT_EXCEEDED|JOINT_VELOCITY_EXCEEDED|"
    r"L0_OBSERVE_SHADOW_DENY|SOFTWARE_ESTOP_LATCHED|FRAME_MISMATCH|"
    r"TOOL_NOT_ALLOWED|EMPTY_TRAJECTORY|EMPTY_WAYPOINTS|FK_EVALUATION_FAILED|"
    r"FK_REQUIRED|INVALID_ENVELOPE_BOX|INVALID_TRAJECTORY_TIMING|MALFORMED_TRAJECTORY"
    r")\b"
)


def _docs_url_for_reason_code(reason_code: str) -> str:
    return f"{DOCS_DENY_CODE_BASE_URL}{reason_code.strip()}"


def _serial_port_users(port: Path) -> list[str]:
    """Processes holding `port` open, as 'name (pid N)'. Linux only; empty elsewhere."""
    users: list[str] = []
    try:
        target = port.resolve()
    except OSError:
        return users
    proc = Path("/proc")
    if not proc.is_dir():
        return users
    for pid_dir in proc.iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            for fd in (pid_dir / "fd").iterdir():
                try:
                    if Path(os.readlink(fd)) == target:
                        name = (pid_dir / "comm").read_text(encoding="utf-8").strip()
                        unit = ""
                        try:
                            for line in (pid_dir / "cgroup").read_text(encoding="utf-8").splitlines():
                                leaf = line.rsplit("/", 1)[-1]
                                if leaf.endswith(".service"):
                                    unit = leaf
                                    break
                        except OSError:
                            pass
                        users.append(f"{unit} ({name}, pid {pid_dir.name})" if unit else f"{name} (pid {pid_dir.name})")
                        break
                except OSError:
                    continue
        except OSError:
            continue
    return users


def _choose_live_probe_port(args: argparse.Namespace, *, by_id_dir: Path | None = None) -> str:
    """Without --port, use the port the gate itself drives (gate.yaml serial_port, then
    BOB_SERIAL_PORT, then the only /dev/serial/by-id device), by its stable by-id name, and say
    where it came from. Never opens a device."""
    from .serial_port import BY_ID_DIR, SOURCE_DEFAULT, choose_servo_port

    if args.port:
        # A port the person typed is used as typed, /dev/ttyACM0 included.
        return args.port
    cfg_port = None
    try:
        cfg_port = GateConfig.load(Path(args.dir).resolve() / "gate.yaml").serial_port
    except Exception:  # noqa: BLE001 - no gate.yaml yet: the other sources still apply
        cfg_port = None
    choice = choose_servo_port(cfg_port, by_id_dir=by_id_dir or BY_ID_DIR)
    args.port = choice.port
    if choice.source == SOURCE_DEFAULT:
        print(f"Using serial port {args.port} (the default; set \"serial_port\" in gate.yaml or pass --port)")
    else:
        print(f"Using serial port {args.port} (from {choice.source})")
    return args.port


def _prepare_live_probe(args: argparse.Namespace) -> int | None:
    """Check what a live SO-ARM101 read needs, with plain fixes. Returns an exit code on failure."""
    try:
        import so_arm101_actuator  # noqa: F401
    except ImportError:
        print("error: reading the SO-ARM101 needs the so-arm101-actuator package.", file=sys.stderr)
        print('Run: uvx --from "robot-gate[so-arm101]" robot-gate ' + " ".join(sys.argv[1:]), file=sys.stderr)
        print('(or install once: uv tool install "robot-gate[so-arm101]")', file=sys.stderr)
        return 2
    from .serial_port import by_id_links

    candidates = by_id_links()
    _choose_live_probe_port(args)
    port = Path(args.port)
    if not port.exists():
        print(f"error: serial port {args.port} not found.", file=sys.stderr)
        if candidates:
            print("Serial devices on this computer (pass one with --port):", file=sys.stderr)
            for c in candidates:
                print(f"  {c}", file=sys.stderr)
        else:
            print("No USB serial devices found. Is the arm's controller board plugged in and powered?", file=sys.stderr)
        return 2
    users = _serial_port_users(port)
    if users:
        print(f"error: {args.port} is already open by {', '.join(users)}.", file=sys.stderr)
        print("Stop that program first; two programs on one servo bus corrupt each other's reads.", file=sys.stderr)
        for u in users:
            if ".service" in u:
                unit = u.split(" ", 1)[0]
                print(f"  systemctl --user stop {unit}   (or sudo systemctl stop {unit}; start it again afterwards)", file=sys.stderr)
        return 2
    return None


#: What a command that runs a check in this process says when the check was not run. The codes
#: are the ones the MCP tool and the gate's routes use.
CHECK_NOT_NOW_SENTENCE = (
    "No check was run, because the gate serving this cell has its motors armed or a check of this cell "
    "is running: run this again when the robot is disarmed and no check is running."
)
CHECK_LOCK_UNAVAILABLE_SENTENCE = (
    "No check was run, because this user cannot open or lock the cell's check lock file ({path}): "
    "make sure this user owns that file and can write it, then run this again."
)


def _check_refusal(exc: BaseException, root: Path) -> tuple[str, str]:
    """(code, sentence) for a check that ``run_gate_check`` refused to run."""
    if isinstance(exc, CheckBusy):
        return "CHECK_NOT_NOW", CHECK_NOT_NOW_SENTENCE
    return "CHECK_LOCK_UNAVAILABLE", CHECK_LOCK_UNAVAILABLE_SENTENCE.format(path=root / CHECK_LOCK_REL)


def _check_refusal_now(root: Path) -> tuple[str, str] | None:
    """The refusal ``run_gate_check`` would give now, or None. Only looks: nothing is created
    or written, so a command can stop before it changes anything."""
    if serving_gate_info(root) is not None and check_lock_busy(root):
        return _check_refusal(CheckBusy(), root)
    try:
        fd = os.open(str(root / CHECK_LOCK_REL), os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return None
    except OSError:
        return _check_refusal(CheckLockUnavailable(), root)
    os.close(fd)
    return None


def _serving_refusal(root: Path) -> tuple[str, str] | None:
    """For a command that writes a new ROBOT.md and cell key into ``root``: refused while a gate
    serves that folder (it holds the serve lock), so nothing is replaced under it."""
    if serving_gate_info(root) is None:
        return None
    return "GATE_ALREADY_SERVING", (
        f"No files were written, because a gate serves {root} now (it holds {root / SERVE_LOCK_REL}). "
        "Use another folder, or stop that gate first."
    )


def _say_check_refused(refusal: tuple[str, str], *, as_json: bool) -> int:
    """Print a refused check as one sentence (or, with --json, as the MCP tool reports it) and
    return exit code 2."""
    code, sentence = refusal
    if as_json:
        print(json.dumps({"ok": False, "code": code, "error": sentence}, indent=2))
    else:
        print(sentence, file=sys.stderr)
    return 2


def _cmd_check(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    root = Path(args.dir).resolve()
    cfg = GateConfig.load(root / "gate.yaml")
    refusal = _check_refusal_now(root)
    if refusal is not None:
        return _say_check_refused(refusal, as_json=bool(args.json))
    provider = None
    if args.live:
        rc = _prepare_live_probe(args)
        if rc is not None:
            return rc
        provider = SOArm101LiveProvider(root / cfg.manifest_path, port=args.port, baud=args.baud)

    try:
        receipt = run_gate_check(
            root,
            cfg,
            telemetry_provider=provider,
            sim_only=args.sim_only,
            enforce_change_check=not getattr(args, "skip_change_check", False),
        )
    except (CheckBusy, CheckLockUnavailable) as exc:
        return _say_check_refused(_check_refusal(exc, root), as_json=bool(args.json))
    except Exception as exc:  # noqa: BLE001
        if not args.live:
            raise
        print(f"error: could not read the arm on {args.port}: {exc}", file=sys.stderr)
        print("Check that the arm has power (the servo supply, not only USB) and that --baud matches (default 1000000).", file=sys.stderr)
        return 2
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    ok_exit = receipt.sim_only_passed if args.sim_only else receipt.passed

    if args.json:
        print(json.dumps(receipt.to_dict(), indent=2))
    else:
        if receipt.passed:
            status = _c("PASS", "32;1")
            print(
                f"robot-gate check: {status}  "
                f"(embodiment={receipt.embodiment}, fp={receipt.fingerprint[:12]}, {elapsed_ms}ms)"
            )
        elif args.sim_only and receipt.sim_only_passed:
            status = _c("PRE-FLIGHT SIM OK", "33;1")
            print(
                f"robot-gate check: {status} "
                f"(Stage 2 hardware_drift: NOT_MEASURED - run with --live before arming physical actuators)"
            )
            print(f"  (embodiment={receipt.embodiment}, fp={receipt.fingerprint[:12]}, {elapsed_ms}ms)")
        else:
            status = _c("FAIL", "31;1")
            print(
                f"robot-gate check: {status}  "
                f"(embodiment={receipt.embodiment}, fp={receipt.fingerprint[:12]}, {elapsed_ms}ms)"
            )
        for s in receipt.stages:
            if s.status == "PASS":
                mark = _c("PASS", "32")
            elif s.status == "NOT_MEASURED":
                mark = _c("NOT_MEASURED", "33")
            else:
                mark = _c("FAIL", "31")
            print(f"  [{mark}] {s.name:20s} - {s.summary}")
            for fail in s.failures:
                print(f"         -> {_c(fail, '31')}")
        print(f"Receipt ({receipt.signature_alg}): {root / cfg.receipt_path}")
    return 0 if ok_exit else 1


def _cmd_change(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    cfg = GateConfig.load(root / "gate.yaml")
    pub = resolve_key_file(root / cfg.public_key_path) if cfg.public_key_path else None

    if args.action == "verify":
        approver_pub = Path(args.approver_pubkey).expanduser().resolve() if getattr(args, "approver_pubkey", None) else None
        res = verify_change_log(
            root,
            pub,
            approver_public_keys=approver_pub,
            require_approver_keys=approver_pub is not None,
            require_pq=bool(getattr(args, "require_pq", False)),
        )
        if args.json:
            print(json.dumps({"valid": res.valid, "count": res.count, "error": res.error, "profile": res.profile}, indent=2))
        elif res.valid:
            print(
                f"Change log OK: {res.count} record(s), signatures and chain intact. "
                f"Signatures: {describe_profile(res.profile)}."
            )
        else:
            print(f"Change log FAILED after {res.count} good record(s): {res.error}", file=sys.stderr)
        return 0 if res.valid else 1

    if args.action == "status":
        st = _change_status(root, cfg)
        if args.json:
            print(json.dumps(st, indent=2))
        else:
            enforced = cfg.hold_motion_on_open_changes
            mark = (_c("OK TO RUN", "32;1") if st["ok_to_run"] else
                    _c("NOT OK TO RUN", "31;1") if enforced else _c("CHANGE NOT ACCEPTED YET", "33;1"))
            print(f"robot-gate change status: {mark}  ({st['reason']})")
            if not st["ok_to_run"]:
                # What the gate does with it, so nobody counts on a stop that is not there.
                print("  The gate refuses every move until this is done (gate.yaml hold_motion_on_open_changes: true)."
                      if enforced else
                      "  The gate does not stop moves for this (gate.yaml hold_motion_on_open_changes is off).")
            for c in st["unrecorded_changes"]:
                print(f"  [{c['kind']}] {c['summary']}")
        return 0 if st["ok_to_run"] else 1

    if args.action in ("confirm", "reject"):
        if args.target is None:
            print(f"error: give the record number, e.g. `robot-gate change {args.action} 3 --by NAME`", file=sys.stderr)
            return 2
        try:
            rec, path = decide(
                root,
                cfg,
                seq=int(args.target),
                by=args.by or "",
                decision="confirmed" if args.action == "confirm" else "rejected",
                note=args.note or "",
                approver_key_path=getattr(args, "approver_key", None),
                approver_id=getattr(args, "approver_id", None),
                approver_kid=getattr(args, "approver_kid", None),
            )
        except (DecisionError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        vault_res = None
        if getattr(args, "push_vault", False):
            vault_res = push_change_to_vault(path, cell_name=root.name, vault_url=getattr(args, "vault_url", None))
        if args.json:
            if vault_res is not None:
                print(json.dumps({"record": rec, "vault_push": vault_res.to_dict()}, indent=2))
            else:
                print(json.dumps(rec, indent=2))
        else:
            print(f"robot-gate change #{rec['seq']}: {rec['verdict'].upper()}  {rec['verdict_note']}")
            sig_algs = ", ".join(s.get("alg", "?") for s in rec.get("signature", []))
            print(f"Record ({sig_algs}): {path}")
            if vault_res is not None:
                print(f"Vault push [{vault_res.status.upper()}]: {vault_res.error or vault_res.change_id}")
        return 0

    if args.action == "log":
        recs = _list_change_records(root)
        if args.json:
            print(json.dumps(recs, indent=2))
            return 0
        if not recs:
            print("No change records yet. Run `robot-gate change` to record the baseline.")
            return 0
        for r in reversed(recs):
            kinds = sorted({c["kind"] for c in r.get("changes", [])})
            print(f"#{r['seq']:<4} {r['at']}  {r['verdict']:<8} gate={r['gate']['result']:<7} {', '.join(kinds) or '-'}")
        return 0

    sim_only = not args.live
    receipt = None
    if not args.no_gate:
        refusal = _check_refusal_now(root)
        if refusal is not None:
            return _say_check_refused(refusal, as_json=bool(args.json))
        provider = None
        if args.live:
            rc = _prepare_live_probe(args)
            if rc is not None:
                return rc
            provider = SOArm101LiveProvider(root / cfg.manifest_path, port=args.port, baud=args.baud)
        try:
            receipt = run_gate_check(root, cfg, telemetry_provider=provider, sim_only=sim_only)
        except (CheckBusy, CheckLockUnavailable) as exc:
            return _say_check_refused(_check_refusal(exc, root), as_json=bool(args.json))
    res = record_change(root, cfg, receipt=receipt, sim_only=sim_only)
    vault_res = None
    if res.record is not None and res.path is not None and getattr(args, "push_vault", False):
        vault_res = push_change_to_vault(res.path, cell_name=root.name, vault_url=getattr(args, "vault_url", None))

    if args.json:
        if vault_res is not None:
            print(json.dumps({"record": res.record, "vault_push": vault_res.to_dict()}, indent=2))
        else:
            print(json.dumps(res.record, indent=2))
    elif res.record is None:
        print(f"No changes since change record #{res.previous_seq}. Nothing recorded.")
    else:
        rec = res.record
        colour = {"baseline": "32;1", "inside": "32;1", "review": "33;1", "blocked": "31;1"}.get(rec["verdict"], "0")
        print(f"robot-gate change #{rec['seq']}: {_c(rec['verdict'].upper(), colour)}  (gate: {rec['gate']['result']})")
        for c in rec["changes"]:
            res_mark = _c("inside", "32") if c["result"] == "inside" else _c("review", "33")
            print(f"  [{c['kind']}] {c['summary']}  ({c['direction']}; {res_mark}: {c['reason']})")
        print(f"  {rec['verdict_note']}")
        if rec["verdict"] == "review":
            print(f"  To decide: `robot-gate change confirm {rec['seq']} --by NAME` or `robot-gate change reject {rec['seq']} --by NAME`.")
        if rec["verdict"] == "blocked" and "manifest signature invalid" in rec["verdict_note"]:
            print("  If you edited ROBOT.md on purpose, re-sign it with `robot-gate sign --dir .`, then run `robot-gate change` again.")
        if args.explain:
            print()
            print("  What the directions mean: tighter = stricter than before; looser = less strict;")
            print("  changed/added/removed = different, no stricter-or-looser judgement; logged = version only.")
            print("  " + rec["statement"])
        print(f"Record ({rec['signature'][0]['alg']}): {res.path}")
        if vault_res is not None:
            print(f"Vault push [{vault_res.status.upper()}]: {vault_res.error or vault_res.change_id}")
    if res.record is None:
        return 0
    return 1 if res.record["verdict"] == "blocked" else 0


def _cmd_sign(args: argparse.Namespace) -> int:
    """Re-sign ROBOT.md with the cell's existing key after an intended edit."""
    root = Path(args.dir).resolve()
    cfg = GateConfig.load(root / "gate.yaml")
    manifest_path = root / cfg.manifest_path
    priv, source = _resolve_signing_key_path(root, cfg.private_key_path)
    if priv is None or not priv.exists():
        print("error: no signing key found. Run `robot-gate init --sign` to create one.", file=sys.stderr)
        return 2
    from .manifest import ManifestLockBusy, ManifestWriteError, manifest_lock, sign_manifest_text, write_manifest_text

    # Under the manifest lock, the way the gate changes ROBOT.md: read once, check that it
    # parses, sign that text in memory, then put it in place in one step. It signs what is there.
    try:
        with manifest_lock(root):
            text = manifest_path.read_text(encoding="utf-8")
            try:
                parsed = load_manifest(manifest_path)
            except Exception as exc:  # noqa: BLE001
                print(f"error: ROBOT.md does not parse, so it was not signed: {exc}", file=sys.stderr)
                return 2
            if parsed.raw_text != text:
                print("error: ROBOT.md changed while it was read. Nothing was changed; run sign again.", file=sys.stderr)
                return 2
            try:
                signed_text, _sig = sign_manifest_text(text, priv, cfg.signing_kid)
            except Exception as exc:  # noqa: BLE001 - a broken key is a plain refusal
                print(
                    f"error: the cell key could not sign ROBOT.md ({type(exc).__name__}). Nothing was changed.",
                    file=sys.stderr,
                )
                return 2
            write_manifest_text(manifest_path, signed_text)
    except ManifestLockBusy:
        print(
            "error: another command is changing ROBOT.md (the manifest lock is held). Nothing was changed. "
            "Try again when it is done.",
            file=sys.stderr,
        )
        return 2
    except ManifestWriteError as exc:
        print(f"error: {exc}. Nothing was changed.", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: ROBOT.md could not be read or locked ({type(exc).__name__}). Nothing was changed.", file=sys.stderr)
        return 2
    print(f"Signed {manifest_path} (kid={cfg.signing_kid}, key from {source}).")
    print("Next: `robot-gate change --dir .` to record what changed and re-run the checks.")
    return 0


def _cmd_foreseen(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    cfg = GateConfig.load(root / "gate.yaml")
    path = root / cfg.foreseen_path
    if args.action == "init":
        if path.exists() and not args.force:
            print(f"error: {path} already exists (use --force to overwrite)", file=sys.stderr)
            return 2
        path.write_text(_foreseen.template(_capture_change_state(root, cfg)), encoding="utf-8")
        print(f"Wrote {path}.")
        print("Edit it so it lists only changes your risk assessment covers, fill in declared_by and")
        print("risk_assessment_ref, then sign it: `robot-gate foreseen sign --dir .`")
        return 0
    if args.action == "sign":
        if args.key:
            key, kid = Path(args.key).expanduser().resolve(), args.kid or "integrator-1"
        else:
            key, _src = _resolve_signing_key_path(root, cfg.private_key_path)
            kid = args.kid or cfg.signing_kid
        if key is None or not key.exists():
            print("error: no signing key found (pass --key PATH)", file=sys.stderr)
            return 2
        try:
            _foreseen.sign(path, key, kid)
        except (_foreseen.ForeseenError, ValueError, FileNotFoundError) as exc:
            print(f"error: not signed: {exc}", file=sys.stderr)
            return 2
        print(f"Signed {path} (kid={kid}).")
        if args.key and not cfg.foreseen_public_key_path:
            print("Set foreseen_public_key_path in gate.yaml to the matching public key, or the file will not verify.")
        print("Next: `robot-gate change --dir .` records the new file (a person must confirm it).")
        return 0
    f = load_foreseen(root, cfg)
    if args.json:
        print(json.dumps({**f.summary(), "rules": f.rules}, indent=2))
    else:
        print(f"{path.name}: {f.status}" + (f" ({f.error})" if f.error else ""))
        if f.rules:
            print(f"  declared by {f.declared_by}, {f.risk_assessment_ref}, kid={f.kid}")
            for i, r in enumerate(f.rules):
                extra = {k: v for k, v in r.items() if k != "kind"}
                print(f"  rule {i}: {r['kind']} {json.dumps(extra)}")
    return 0 if f.usable else 1


def _cmd_why(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    cfg = GateConfig.load(root / "gate.yaml")
    receipt_path = root / cfg.receipt_path
    if not receipt_path.exists():
        print("No gate_receipt.json found yet. Run `robot-gate check` first.", file=sys.stderr)
        return 1
    receipt = GateReceipt.load(receipt_path)
    if receipt.passed:
        status_text = "PASS"
    elif receipt.sim_only_passed:
        status_text = "PRE-FLIGHT SIM OK (Stage 2 hardware_drift: NOT_MEASURED)"
    else:
        status_text = "FAIL"
    print(f"Last receipt: {status_text} at {receipt.ts_utc} (fp={receipt.fingerprint[:12]})")
    diff = receipt.fingerprint_diff
    if any(diff.get(k) for k in ("added", "removed", "changed")):
        print("Changes since prior receipt:")
        for k in ("added", "changed", "removed"):
            if diff.get(k):
                print(f"  {k}: {', '.join(diff[k])}")

    hw_status = receipt.stage_status("hardware_drift")
    if hw_status == "NOT_MEASURED":
        print("Stage 2 hardware_drift: NOT_MEASURED — run with --live before arming physical hardware")

    failed = [s for s in receipt.stages if s.status == "FAIL"]
    if not failed and receipt.passed:
        print("All 4 gate stages passed.")
    elif not failed and hw_status == "NOT_MEASURED":
        print("Stages 1, 3, and 4 passed; hardware telemetry verification is still required before live actuation.")
    else:
        print("Blocking failures:")
        for s in failed:
            print(f"  [{s.name}]")
            for f in s.failures:
                match = _KNOWN_REASON_CODE_RE.search(f)
                if match:
                    code = match.group(1)
                    print(f"    - {f} (Docs: {_docs_url_for_reason_code(code)})")
                else:
                    print(f"    - {f}")

    # Inspect recent audit denials to surface reason_code + exact docs URL
    audit_path = root / cfg.audit_path
    if audit_path.is_file():
        recent_denies: list[tuple[str, str, str]] = []
        for line in audit_path.read_text(encoding="utf-8").splitlines()[-50:]:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if str(rec.get("decision", "")).upper() != "DENY":
                continue
            details = rec.get("details") or {}
            rc = str(details.get("reason_code") or "").strip()
            if rc:
                reason = str(details.get("reason") or rec.get("event") or "")
                recent_denies.append((str(rec.get("ts", "")), rc, reason))
        if recent_denies:
            print("Recent denied commands:")
            for ts, rc, reason in recent_denies[-5:]:
                suffix = f" - {reason}" if reason else ""
                print(f"  [{ts}] {rc}{suffix} | Docs: {_docs_url_for_reason_code(rc)}")

    return 0 if receipt.passed else 1


def _cmd_stack(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    stack = inspect_oss_stack(root)
    if args.json:
        print(json.dumps(stack, indent=2))
    else:
        print(format_oss_stack_text(stack))
    return 0


def _default_pub_path(priv: Path) -> Path:
    name = priv.name
    if ".key." in name:
        return priv.with_name(name.replace(".key.", ".pub.", 1))
    return priv.with_name(priv.stem + ".pub.json")


def _cmd_keys_new(args: argparse.Namespace) -> int:
    out = Path(args.out).expanduser().resolve()
    pub = Path(args.pub).expanduser().resolve() if args.pub else _default_pub_path(out)
    if out.exists() and not args.force:
        print(f"error: {out} exists; pass --force to replace it (anything pinned to the old key stops verifying)", file=sys.stderr)
        return 2
    key = generate_keypair_files(out, pub)
    print(f"Wrote {out} (mode 0600) and {pub}")
    print(f"  profile pqc-hybrid-v1 (ML-DSA-65 + Ed25519), pq_kid {key.pq_kid}")
    return 0


def _cmd_keys_upgrade(args: argparse.Namespace) -> int:
    src = Path(args.key).expanduser().resolve()
    if not src.is_file():
        print(f"error: {src} not found", file=sys.stderr)
        return 2
    try:
        key = load_signing_key(src)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if key.is_hybrid:
        print(f"{src} already has an ML-DSA-65 half (pq_kid {key.pq_kid}); nothing to do.")
        return 0
    out = Path(args.out).expanduser().resolve() if args.out else (src.with_suffix(".json") if src.suffix == ".pem" else src)
    pub = Path(args.pub).expanduser().resolve() if args.pub else _default_pub_path(out)
    hybrid = generate_signing_key(key.ed25519)
    write_key_files(hybrid, out, pub)
    print(f"Wrote {out} (mode 0600) and {pub}; the Ed25519 half is unchanged, pq_kid {hybrid.pq_kid}")
    if out != src:
        print(f"Point gate.yaml at the new files, then remove {src} once nothing reads it.")
    print("Re-sign with the hybrid key: robot-gate sign, robot-gate foreseen sign, and the next robot-gate check.")
    return 0


def _cmd_keys_show(args: argparse.Namespace) -> int:
    p = Path(args.key).expanduser().resolve()
    try:
        pub = load_public_keys(p)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 2
    from .pqsig import jwk_thumbprint

    jwk = pub.okp_jwk()
    info = {
        "path": str(p),
        "profile": pub.profile,
        "ed25519_kid": jwk_thumbprint(jwk["x"]),
        "pq_kid": pub.pq_kid,
    }
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"{p}: {describe_profile(pub.profile)}")
        print(f"  Ed25519 kid (RFC 7638): {info['ed25519_kid']}")
        print(f"  pq_kid: {info['pq_kid'] or 'none (no ML-DSA-65 half)'}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    res = verify_cell_workspace(root, require_pq=bool(getattr(args, "require_pq", False)))
    if args.json:
        print(json.dumps(res, indent=2))
    elif res["ok"]:
        m = res["checks"]["manifest"]
        e = res["checks"]["envelope"]
        a = res["checks"]["audit"]
        print(
            f"VERIFIED: {root} "
            f"(ROBOT.md v{m.get('schema_version', '?')} [{m.get('embodiment', '?')}], "
            f"envelope={e.get('format', '?')}, "
            f"bounded-embodiment {res['bounded_embodiment_version']}, "
            f"audit={a.get('record_count', 0)} record(s))"
        )
        print(f"  ROBOT.md signature: {describe_profile(m.get('signature_profile'))}")
    else:
        print(f"FAILED: {root} ({len(res['errors'])} error(s))", file=sys.stderr)
        for err in res["errors"]:
            print(f"  - {err}", file=sys.stderr)
    return 0 if res["ok"] else 1


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    cfg = GateConfig.load(root / "gate.yaml")
    res = verify_audit_chain(root / cfg.audit_path)
    if res.valid:
        print(f"INTACT: {res.record_count} audit records verified (head={res.head_hash[:16]})")
        return 0
    print(f"TAMPERED/INVALID: {res.error}", file=sys.stderr)
    try:
        scan = scan_audit_lines((root / cfg.audit_path).read_bytes())
    except OSError:
        scan = None
    if scan is not None and scan.problem is None and scan.torn_lines:
        print("This is a line cut short, as a power cut or a full disk leaves.\n"
              f"Next: robot-gate audit repair --dir {shlex.quote(str(root))}", file=sys.stderr)
    else:
        print("This is not a line cut short, so robot-gate audit repair does not change it.\n"
              f"Next: a person must look at {root / cfg.audit_path} before the robot runs.", file=sys.stderr)
    return 1


def _cmd_audit_repair(args: argparse.Namespace) -> int:
    """Move torn audit lines (writes cut short) aside and record the repair; refuse any other
    damage without changing anything."""
    root = Path(args.dir).resolve()
    cfg_path = root / "gate.yaml"
    cfg = GateConfig.load(cfg_path) if cfg_path.exists() else GateConfig()
    res = repair_torn_audit_lines(root / cfg.audit_path)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": res.ok,
                    "message": res.message,
                    "moved_lines": list(res.moved_lines),
                    "moved_to": res.moved_to,
                    "repair_row_hash": res.repair_row_hash,
                },
                indent=2,
            )
        )
    elif res.ok:
        print(res.message)
    else:
        print(res.message, file=sys.stderr)
    return 0 if res.ok else 1


def _cmd_verify_report(args: argparse.Namespace) -> int:
    key_path = Path(args.key).resolve() if args.key else None
    res = verify_bounded_report_dir(Path(args.run_dir).resolve(), public_key_path=key_path)
    if args.json:
        print(json.dumps(res, indent=2))
    elif res["consistent"]:
        print(f"CONSISTENT ({res['verified_via']}): verdict={res['verdict']} warnings={res['warning_count']}")
    else:
        print(f"INCONSISTENT ({res['verified_via']}): {res['error_count']} error(s)", file=sys.stderr)
        for err in res["errors"]:
            print(f"  - {err}", file=sys.stderr)
    return 0 if res["consistent"] else 1


def _cmd_install_hook(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    git_dir = root / ".git"
    if not git_dir.is_dir():
        print(f"error: no .git directory found in {root}", file=sys.stderr)
        return 2
    hook_path = git_dir / "hooks" / "pre-commit"
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    hook_path.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'echo "[robot-gate] Running local change-triggered regression gate..."\n'
        'robot-gate check --dir "$(git rev-parse --show-toplevel)" --sim-only\n',
        encoding="utf-8",
    )
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed local git pre-commit hook -> {hook_path}")
    return 0


def _render_systemd_unit(
    *,
    workspace_dir: Path,
    port: int,
    host: str = "127.0.0.1",
    user: str | None = None,
) -> str:
    from .phone_cli import _unit_quote

    ws_str = str(workspace_dir)
    _check_unit_path(ws_str)
    if not (1 <= int(port) <= 65535):
        raise ValueError(f"Port must be between 1 and 65535 (got {port})")
    user_line = ""
    if user is not None:
        cleaned_user = user.strip()
        if not cleaned_user or any(ch in cleaned_user for ch in ("\n", "\r", " ", "\t")):
            raise ValueError(f"Invalid systemd --user value: {user!r}")
        user_line = f"User={cleaned_user}\n"

    return (
        "[Unit]\n"
        "Description=Graft Robotics robot-gate offline on-robot deployment harness\n"
        "Documentation=https://graftrobotics.ai/docs/\n"
        "After=local-fs.target network.target\n"
        "Wants=local-fs.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"{user_line}"
        f"WorkingDirectory={ws_str.replace('%', '%%')}\n"
        "Environment=PYTHONDONTWRITEBYTECODE=1\n"
        "# Optional isolated signing-key custody (recommended in production, chmod 0400):\n"
        "# Environment=GRAFT_SIGNING_KEY_PATH=/etc/robot-gate/keys/robot_gate.key.pem\n"
        "# No pre-start check: it would replace a live receipt with a simulated one at every start.\n"
        "# Arming re-checks the receipt anyway.\n"
        f"ExecStart=/usr/bin/env robot-gate serve --dir {_unit_quote(ws_str)} --host {_unit_quote(str(host))} "
        f"--port {int(port)}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "NoNewPrivileges=true\n"
        "PrivateTmp=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _check_unit_path(text: str) -> None:
    """A path a unit file carries: no backslash and no control character (RS4-17). A line that
    ends in a backslash would join the next line of the unit to it."""
    if "\\" in text or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError(f"the path {text!r} has a backslash or a control character, which a unit file cannot "
                         "carry safely. Use a folder whose path has neither")


def _render_user_systemd_unit(*, workspace_dir: Path, port: int, host: str, exec_path: str) -> str:
    """The gate as a systemd user unit of this user (``install-systemd --user-unit``): an absolute
    ExecStart, no ``User=``, no pre-start check."""
    from .phone_cli import _unit_quote

    ws_str = str(workspace_dir)
    _check_unit_path(ws_str)
    _check_unit_path(str(exec_path))
    if not (1 <= int(port) <= 65535):
        raise ValueError(f"Port must be between 1 and 65535 (got {port})")
    if not Path(exec_path).is_absolute():
        raise ValueError("ExecStart must start with an absolute path")
    exec_line = " ".join(
        _unit_quote(a) for a in (exec_path, "serve", "--dir", ws_str, "--host", str(host), "--port", str(int(port)))
    )
    return (
        "# robot-gate for one cell, as a systemd user unit. Written by\n"
        "# `robot-gate install-systemd --user-unit`. It runs as the user who wrote it.\n"
        "# Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.\n"
        "\n"
        "[Unit]\n"
        f"Description=robot-gate for the cell in {ws_str.replace('%', '%%')} ({host}:{int(port)})\n"
        "Documentation=https://graftrobotics.ai/docs/\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={ws_str.replace('%', '%%')}\n"
        "Environment=PYTHONDONTWRITEBYTECODE=1\n"
        "Environment=PYTHONUNBUFFERED=1\n"
        "# No pre-start check: it would replace a live receipt with a simulated one at every start.\n"
        f"ExecStart={exec_line}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "UMask=0077\n"
        "NoNewPrivileges=yes\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


SERVE_LOCK_REL = Path(".robot-gate") / "serve.lock"


def _serve_lock_held(root: Path) -> bool:
    """True when a gate serving ``root`` holds its serve lock (``<cell>/.robot-gate/serve.lock``,
    held by ``robot-gate serve`` for its whole life). The lock is tried and released at once;
    the file is never created here. A gate of 0.8.0 holds no such lock."""
    import fcntl

    try:
        fd = os.open(str(root / SERVE_LOCK_REL), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        os.close(fd)  # closing the file releases a lock this call took
    return False


def _is_loopback_host(host: str) -> bool:
    text = host.strip().lower()
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _install_ask(question: str) -> str | None:
    """Ask at a terminal; None without one (then the command refuses instead). Tests replace it."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None
    try:
        return input(question)
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def _wait_for_gate_health(port: int, timeout_s: float) -> dict[str, Any] | None:
    from .phone_cli import fetch_json

    deadline = time.monotonic() + timeout_s
    while True:
        doc, _err = fetch_json(f"http://127.0.0.1:{int(port)}/v1/health", timeout=1.5)
        if doc is not None:
            return doc
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.5)


def _install_user_unit(args: argparse.Namespace, root: Path, *, wait_s: float = 20.0) -> int:
    """``install-systemd --user-unit [--now]``: write ~/.config/systemd/user/robot-gate.service,
    reload the user manager, and with --now enable and start it. Every systemctl call goes through
    ``phone_cli.run_service_tool``; only this command may enable and start the gate's own unit."""
    import getpass

    from . import phone_cli as pc
    from .phone_link import LinkSetupError

    as_json = bool(args.json)

    def fail(msg: str, code: int, next_step: str | None = None) -> int:
        if as_json:
            print(json.dumps({"ok": False, "error": msg, "next": next_step}, indent=2))
        else:
            print(f"robot-gate install-systemd: {msg}")
            if next_step:
                print(f"Next: {next_step}")
        return code

    if args.user:
        return fail("--user NAME is for a system unit; a user unit runs as you. Leave out one of them.", 2)
    if args.out:
        return fail("--out writes a system unit file; a user unit always goes to "
                    f"{pc.user_unit_dir() / pc.GATE_UNIT_NAME}. Leave out one of them.", 2)
    if not (root / "gate.yaml").is_file():
        return fail(f"{root} is not a robot-gate cell (no gate.yaml)", 2, f"robot-gate init --dir {root}")
    if str(args.host).strip() != "127.0.0.1" and _is_loopback_host(str(args.host)):
        # localhost can listen on ::1 only, and go-live and the phone link reach the gate on
        # 127.0.0.1 (FIXLIST-gate-3 B3).
        return fail(f"--host {args.host}: the user unit listens on 127.0.0.1 only, the address go-live and the phone "
                    "link use to reach the gate. Leave out --host.", 2,
                    f"robot-gate install-systemd --user-unit --dir {shlex.quote(str(root))}"
                    + (" --now" if args.now else ""))
    if not _is_loopback_host(str(args.host)):
        return fail(f"--host {args.host} would let other computers reach the gate. The user unit listens on this "
                    "computer only (127.0.0.1), and phones reach it through the phone link. A gate other computers "
                    "reach needs its own user, a token and TLS: see docs/GATE_HOST_HARDENING.md.", 2,
                    f"robot-gate install-systemd --user-unit --dir {shlex.quote(str(root))}"
                    + (" --now" if args.now else ""))
    try:
        exe = pc.robot_gate_executable()
        text = _render_user_systemd_unit(workspace_dir=root, port=int(args.port), host=str(args.host), exec_path=exe)
    except (LinkSetupError, ValueError) as exc:
        return fail(str(exc), 2)
    serve_line = f"robot-gate serve --dir {shlex.quote(str(root))} --host {args.host} --port {int(args.port)}"
    if not pc.user_manager_running():
        return fail("this computer has no systemd user manager, so the gate cannot run as a user service here. "
                    "Run it yourself in a terminal and keep that terminal open.", 1, serve_line)
    unit_path = pc.user_unit_dir() / pc.GATE_UNIT_NAME
    # A running gate's unit is replaced only after a yes (RS4-13): a changed unit takes effect at
    # the next start, and the gate would then serve another cell or port without a word.
    try:
        old_text = unit_path.read_text(encoding="utf-8") if unit_path.is_file() else None
    except OSError:
        old_text = None
    # Asked for every state but inactive (FIXLIST-gate-3 B3): a unit that is starting, restarting,
    # reloading, stopping or failed would also run the new unit at its next start.
    state = pc.unit_state(pc.GATE_UNIT_NAME) if old_text is not None and old_text != text else "inactive"
    if state != "inactive":
        old_argv = pc.unit_exec_argv(old_text or "") or []

        def opt(name: str) -> str | None:
            return old_argv[old_argv.index(name) + 1] if name in old_argv[:-1] else None

        how = ("is running" if state == "active" else
               f"is not stopped (systemctl says {pc._clean(state, 40) or 'nothing'})")
        what = (f"{pc.GATE_UNIT_NAME} {how} and serves {opt('--dir') or 'a cell'} on "
                f"{opt('--host') or '127.0.0.1'}:{opt('--port') or '?'}")
        answer = None if as_json else globals()["_install_ask"](
            f"{what}. Replace its unit with this one? It takes effect when the gate next starts. [y/N] ")
        if answer is None:
            return fail(f"{what}, so its unit was not changed.", 1,
                        f"systemctl --user stop {pc.GATE_UNIT_NAME}, then run this again")
        if answer.strip().lower() not in ("y", "yes"):
            print("Nothing was changed.")
            return 1
    try:
        changed = pc.write_unit_file(unit_path, text)
    except OSError as exc:
        return fail(f"could not write {unit_path}: {exc}", 2)
    reload = pc._svc("systemctl", "--user", "daemon-reload")
    if reload.returncode != 0:
        return fail("systemctl --user daemon-reload failed", 1, "journalctl --user -n 50")
    started = False
    already = False
    other_gate = None
    if args.now:
        if pc.unit_active(pc.GATE_UNIT_NAME):
            already = True  # never restarted by this command
        else:
            if _serve_lock_held(root):
                return fail(f"a gate already serves {root} (it holds {root / SERVE_LOCK_REL}), so a second one "
                            "was not started. The unit was written.", 1,
                            "robot-gate phone status (to see which gate runs), or stop that gate first")
            holders = pc.port_holders(int(args.port))
            if holders:
                health, _err = pc.fetch_json(f"http://127.0.0.1:{int(args.port)}/v1/health")
                ws = (health or {}).get("workspace")
                same = isinstance(ws, str) and pc._same_dir(ws, root) and pc.gate_listener_state_ok(int(args.port))
                if not same and isinstance(health, dict) and ("workspace" in health or "version" in health):
                    # A gate (of another cell, of another user, or older than 0.9.0 with no serve
                    # lock): never a second gate beside it on another port.
                    return fail(
                        f"port {int(args.port)} is taken by {pc.describe_holder(holders[0])}, which answers as a "
                        "robot-gate gate, so the gate's unit was written but not started. A second gate is not "
                        "started beside it. Stop that gate first.",
                        1,
                    )
                if not same:
                    return fail(
                        f"port {int(args.port)} is taken by {pc.describe_holder(holders[0])}, so the gate's unit was "
                        "written but not started. Stop that process, or pass --port.",
                        1,
                    )
                other_gate = pc.describe_holder(holders[0])
        if not already and other_gate is None:
            for verb in ("enable", "start"):
                r = pc._svc("systemctl", "--user", verb, pc.GATE_UNIT_NAME, allow_gate_start=True)
                if r.returncode != 0:
                    why = (r.stderr or r.stdout).strip().splitlines()
                    return fail(f"systemctl --user {verb} {pc.GATE_UNIT_NAME} failed: {why[-1] if why else ''}".rstrip(),
                                1, f"journalctl --user -u {pc.GATE_UNIT_NAME} -n 50")
            started = True
            if _wait_for_gate_health(int(args.port), wait_s) is None:
                return fail(f"the gate did not answer on 127.0.0.1:{int(args.port)} within {int(wait_s)} s", 1,
                            f"journalctl --user -u {pc.GATE_UNIT_NAME} -n 50")
    user = getpass.getuser()
    linger = pc.linger_enabled(user)
    nxt = "robot-gate phone pair" if args.now else f"systemctl --user enable --now {pc.GATE_UNIT_NAME}"
    payload = {"ok": True, "unit": str(unit_path), "unit_changed": changed, "exec_start": exe,
               "workspace_dir": str(root), "host": str(args.host), "port": int(args.port), "started": started,
               "already_running": already, "linger": linger, "next": nxt,
               "safety_boundary": SAFETY_BOUNDARY_STATEMENT}
    if as_json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"{'Wrote' if changed else 'Kept'} the gate's user unit -> {unit_path}")
    print(f"  Runs:      {exe} serve --dir {root}")
    print(f"  Listens:   http://{args.host}:{int(args.port)}/ (this computer only)")
    if started:
        print(f"  Service:   {pc.GATE_UNIT_NAME} enabled and started; the gate answers.")
    elif other_gate is not None:
        print(f"  Service:   a gate for this cell already runs on port {int(args.port)} ({other_gate}); "
              f"{pc.GATE_UNIT_NAME} was written and not started.")
    elif already:
        print(f"  Service:   {pc.GATE_UNIT_NAME} was already running and was not restarted."
              + (" Restart it yourself to use the new unit." if changed else ""))
    else:
        print(f"  Service:   {pc.GATE_UNIT_NAME} written, not started (add --now to start it).")
    for line in pc.linger_lines("the gate", user, linger):
        print(line)
    print("Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.")
    print(f"Next: {nxt}")
    return 0


def _cmd_install_systemd(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    if getattr(args, "user_unit", False):
        return _install_user_unit(args, root)
    if getattr(args, "now", False):
        msg = "--now starts the unit, which only works with --user-unit (a system unit is installed with sudo)"
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2
    try:
        unit_text = _render_systemd_unit(
            workspace_dir=root,
            port=int(args.port),
            host=str(args.host),
            user=args.user,
        )
    except ValueError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    out_path: Path | None = None
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(unit_text, encoding="utf-8")

    payload = {
        "ok": True,
        "workspace_dir": str(root),
        "host": str(args.host),
        "port": int(args.port),
        "user": args.user,
        "out_file": str(out_path) if out_path is not None else None,
        "unit": unit_text,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    elif out_path is not None:
        print(f"Generated systemd unit -> {out_path}")
        print(f"  Workspace : {root}")
        print(f"  Listen    : http://{args.host}:{int(args.port)}/")
        if args.user:
            print(f"  User      : {args.user}")
        print(
            f"  Install   : sudo cp \"{out_path}\" /etc/systemd/system/robot-gate.service && "
            "sudo systemctl daemon-reload && sudo systemctl enable --now robot-gate"
        )
        print(f"  Simpler   : robot-gate install-systemd --user-unit --dir {root} --now (runs as you, no sudo)")
    else:
        print(unit_text, end="")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import os

    if not _server_extra_available():
        print(SERVER_EXTRA_HINT.format(dir=f'"{Path(args.dir).resolve()}"'), file=sys.stderr)
        return 2
    from .server import _is_loopback_host

    if not str(args.host or "").strip():
        # An empty host listens on every interface, so it is never taken as loopback.
        print(
            "ERROR: --host is empty. An empty host listens on every network interface. "
            "Give an address: 127.0.0.1 for this computer only, or the network address to "
            "listen on (with GRAFT_API_TOKEN set).",
            file=sys.stderr,
        )
        return 2
    env_token = bool((os.environ.get("GRAFT_API_TOKEN") or "").strip())
    if getattr(args, "network_token", None):
        if _is_loopback_host(args.host):
            print("ERROR: --network-token is for a gate that other devices reach. Add --host with this "
                  "computer's address on the robot's network.", file=sys.stderr)
            return 2
        if env_token:
            print("ERROR: GRAFT_API_TOKEN is set, and --network-token was given. Use one of them.", file=sys.stderr)
            return 2
    elif not _is_loopback_host(args.host) and not env_token:
        print(
            "ERROR: Non-loopback --host binding requires GRAFT_API_TOKEN to be set (every request from another machine "
            "needs it). Or add --network-token: the gate then keeps a token in a file only its own account can read."
        )
        return 2

    root = Path(args.dir).resolve()
    try:
        cfg = GateConfig.load(root / "gate.yaml")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    # One serving gate per cell: the serve lock comes before anything is built or written, and
    # is held for the life of this process. A second serve on the cell changes nothing.
    from .gate import GateAlreadyServing, acquire_serve_lock

    try:
        serve_lock = acquire_serve_lock(root)
    except GateAlreadyServing as exc:
        print(f"ERROR: {exc} Stop that gate first, or use it.", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"ERROR: could not open the serve lock .robot-gate/serve.lock ({type(exc).__name__}: "
            f"{exc.strerror or exc}). Nothing was changed.",
            file=sys.stderr,
        )
        return 2
    try:
        return _serve_locked(args, root, cfg, serve_lock)
    finally:
        serve_lock.release()


def _bind_serve_socket(host: str, port: int) -> Any:
    """Bind and listen on ``host:port`` before the gate's runtime is built, so a port that is
    taken stops ``serve`` before any start-of-gate work."""
    import socket

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)
    last: OSError | None = None
    for family, socktype, proto, _canon, addr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == getattr(socket, "AF_INET6", None):
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(addr)
            sock.listen(2048)
            sock.set_inheritable(True)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise last or OSError(f"could not bind {host}:{port}")


#: Where the commands on this computer and HearAura's link look for the gate.
LOCAL_HOST = "127.0.0.1"


def _bind_local_socket(sock: Any, port: int) -> Any | None:
    """A second socket on 127.0.0.1 for a gate that ``sock`` puts on one network address only, so
    HearAura's link, go-live and ``hold release`` reach it. None when ``sock`` covers 127.0.0.1."""
    import socket

    if sock.family == socket.AF_INET and sock.getsockname()[0] in (LOCAL_HOST, "0.0.0.0"):
        return None
    return _bind_serve_socket(LOCAL_HOST, port)


def _gate_server(config: Any, local_sock: Any | None) -> Any:
    """The uvicorn server. ``local_sock`` is served without TLS, also when the network side has
    it: the commands and the link speak plain HTTP to 127.0.0.1, and nothing leaves this computer."""
    import asyncio

    import uvicorn

    if local_sock is None:
        return uvicorn.Server(config)

    class _GateServer(uvicorn.Server):
        async def startup(self, sockets: Any = None) -> None:
            await super().startup(sockets=sockets)

            def protocol() -> Any:
                return config.http_protocol_class(
                    config=config, server_state=self.server_state, app_state=self.lifespan.state
                )

            self.servers.append(await asyncio.get_running_loop().create_server(
                protocol, sock=local_sock, backlog=config.backlog
            ))

    return _GateServer(config)


def _print_network_token(token: str, *, made: bool, path: Path) -> None:
    """A new token is shown once, to a person at a terminal; never in a log or to an agent."""
    from .phone_cli import agent_marker

    if not made:
        print(f"Network token: the one in {path}. Lost it? Start with --network-token new.")
    elif sys.stdout.isatty() and not agent_marker():
        print(f"New network token, shown only now: {token}")
        print("Type it into the glasses or the other device. It cannot release a HOLD or approve a move.")
    else:
        print(f"New network token in {path}. It is not shown here.")


def _serve_locked(args: argparse.Namespace, root: Path, cfg: GateConfig, serve_lock: Any) -> int:
    import os

    import uvicorn

    from .device_auth import (
        TLS_DIR_REL,
        ensure_self_signed_cert,
        format_fingerprint,
        gate_secret_paths,
        secret_file_problems,
    )
    from .server import _is_loopback_host, create_app

    # Refuse to serve while a secret file is readable by its group or by others (RG-5).
    problems = secret_file_problems(gate_secret_paths(root, cfg))
    if problems:
        print("ERROR: robot-gate will not serve while secret files are group- or world-readable:", file=sys.stderr)
        for msg in problems:
            print(f"  - {msg}", file=sys.stderr)
        print("Fix the modes (chmod 600) or see docs/GATE_HOST_HARDENING.md.", file=sys.stderr)
        return 2
    # Secret folders open to group or others: a warning in this release, a refusal in the next.
    # A secret folder that is a link (or a link loop) is reported the same way. Neither check
    # ever stops the gate from starting.
    from .secret_modes import linked_secret_folders, loose_secret_folders

    try:
        for loose in loose_secret_folders(root, cfg):
            print(f"WARNING: {loose.message()}", file=sys.stderr)
        for linked in linked_secret_folders(root, cfg):
            print(f"WARNING: {linked.message()}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - a warning never stops the gate
        print(f"WARNING: could not check the secret folders' modes ({type(exc).__name__}: {exc})", file=sys.stderr)

    from .watch_origin import parse_watch_origins

    try:
        watch_origins = sorted(parse_watch_origins(
            getattr(args, "watch_origin", None),
            own_names=[args.host, *(getattr(args, "tls_san", None) or [])],
            own_port=int(args.port),
        ))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    tls_files: tuple[Path, Path] | None = None
    tls_sha: str | None = None
    if getattr(args, "tls", False):
        hosts = ["localhost"]
        ips = ["127.0.0.1"]
        if args.host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "::"):
            (ips if re.fullmatch(r"[0-9.:a-fA-F]+", args.host) else hosts).append(args.host)
        for extra in getattr(args, "tls_san", None) or []:
            (ips if re.fullmatch(r"[0-9.:a-fA-F]+", extra) else hosts).append(extra)
        cert_path, key_path, tls_sha, created = ensure_self_signed_cert(
            root / TLS_DIR_REL, hostnames=hosts, ip_addresses=ips
        )
        tls_files = (cert_path, key_path)
        # Shown on this console only. The phone pins it from the pairing QR on the cell console.
        print(f"TLS certificate {'created' if created else 'in use'}: {cert_path}")
        print(f"TLS SHA-256 fingerprint (compare on the phone): {format_fingerprint(tls_sha)}")
    elif not _is_loopback_host(args.host):
        print(
            "WARNING: serving on the network without TLS. Bearers can be read on the wire, and the "
            "HearAura cockpit refuses to pair with a non-loopback gate that has no TLS. Use --tls."
        )

    watchdog_url = (
        getattr(args, "watchdog_url", None) or os.environ.get("GRAFT_WATCHDOG_URL") or ""
    ).strip()
    enable_watchdog_pusher = bool(watchdog_url) and not bool(
        getattr(args, "no_watchdog_pusher", False)
    )
    # The port is bound before the runtime is built: a port that is taken stops here, before the
    # clear token file, the bearer file or the audit log is touched.
    try:
        sock = _bind_serve_socket(args.host, int(args.port))
    except OSError as exc:
        print(
            f"ERROR: could not listen on {args.host}:{args.port} ({exc.strerror or exc}). "
            "Nothing was changed.",
            file=sys.stderr,
        )
        return 3
    bound_port = int(sock.getsockname()[1])
    try:
        local_sock = _bind_local_socket(sock, bound_port)
    except OSError as exc:
        # Never without it: a HOLD sent to 127.0.0.1 would arrive at whatever listens there.
        sock.close()
        print(
            f"ERROR: could not listen on {LOCAL_HOST}:{bound_port} ({exc.strerror or exc}). The gate needs "
            "it for HearAura and for robot-gate hold release. Stop the other gate on this port, or give "
            "another --port. Nothing was changed.",
            file=sys.stderr,
        )
        return 3

    def close_sockets() -> None:
        sock.close()
        if local_sock is not None:
            local_sock.close()

    network_token: str | None = None
    if getattr(args, "network_token", None):
        from . import network_token as nt

        try:
            network_token = None if args.network_token == "new" else nt.read(root)
            made = network_token is None
            network_token = network_token or nt.make(root)
        except nt.NetworkTokenError as exc:
            close_sockets()
            print(f"ERROR: {exc}. The gate did not start.", file=sys.stderr)
            return 2
        _print_network_token(network_token, made=made, path=root / nt.NETWORK_TOKEN_REL)
    serve_lock.write_info(host=str(args.host), port=bound_port, tls=tls_files is not None)

    try:
        app = create_app(
            root,
            cfg,
            bind_host=args.host,
            api_token=network_token,
            watchdog_url=watchdog_url or None,
            enable_watchdog_pusher=enable_watchdog_pusher,
            tls_sha256=tls_sha,
            full_auto_watchdog_interval_s=1.0,
            serving=True,
            watch_origins=watch_origins,
        )
    except ValueError as exc:
        close_sockets()
        if watch_origins and "--watch-origin" in str(exc):
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        raise
    except BaseException:
        close_sockets()
        raise
    for origin in watch_origins:
        print(f"Watch page: {origin} may read the status and stop the robot, nothing else.")
    scheme = "https" if tls_files else "http"
    print(f"Graft Robotics Cell Console -> {scheme}://{args.host}:{bound_port}/")
    if local_sock is not None:
        print(f"On this computer            -> http://{LOCAL_HOST}:{bound_port}/")
    choice = getattr(app.state.runtime, "servo_port_choice", None)
    if choice is not None:
        print(f"Servo port: {choice.port} ({choice.source})")
        if choice.not_chosen_reason:
            print(
                f"NOTE: the only serial device was not chosen by itself: {choice.not_chosen_reason}. "
                'If it is the arm, set "serial_port" in gate.yaml and restart the gate '
                "(robot-gate go-live prints the line)."
            )
    if enable_watchdog_pusher:
        print(f"Rust Watchdog Heartbeat Pusher -> ACTIVE ({watchdog_url})")
    print(SAFETY_BOUNDARY_STATEMENT)
    timer: threading.Timer | None = None
    if getattr(args, "open", False):
        timer = _schedule_browser_open(args.host, int(args.port))
    try:
        # proxy_headers=False: the gate decides "this caller is on this machine" from the socket
        # peer, so no X-Forwarded-For header may change it (uvicorn trusts them by default).
        # uvicorn serves on the socket bound above.
        ssl_kw: dict[str, Any] = {}
        if tls_files is not None:
            ssl_kw = {"ssl_certfile": str(tls_files[0]), "ssl_keyfile": str(tls_files[1])}
        config = uvicorn.Config(app, host=args.host, port=bound_port, proxy_headers=False, **ssl_kw)
        _gate_server(config, local_sock).run(sockets=[sock])
    finally:
        if timer is not None:
            timer.cancel()
        close_sockets()
    return 0


def _sign_cell_and_envelope(
    root: Path,
    manifest_path: Path,
    emb_name: str,
    *,
    signing_kid: str,
    label: str = "Generated",
) -> tuple[GateConfig, Any, Path]:
    """Generate Ed25519 keys, sign ROBOT.md, write gate.yaml + baseline snapshot + signed envelope.json."""
    cfg = GateConfig(embodiment=emb_name, require_signed_manifest=True, signing_kid=signing_kid)
    priv = root / str(cfg.private_key_path)
    pub = root / str(cfg.public_key_path)
    generate_ed25519_keypair(priv, pub)
    sign_manifest(manifest_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment(emb_name)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)

    env_doc = build_envelope_doc(
        machine_id=emb.name,
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
        frame="base_link",
    )
    env_ok, env_note = validate_envelope_doc(env_doc)
    if not env_ok:
        raise RuntimeError(f"{label} Envelope 0.2 failed validation: {env_note}")
    signed_env, _ = sign_envelope_doc(env_doc, priv)
    envelope_path = root / "envelope.json"
    envelope_path.write_text(json.dumps(signed_env, indent=2) + "\n", encoding="utf-8")
    return cfg, emb, envelope_path


def _run_ros2_zero_install_demo(args: argparse.Namespace) -> int:
    """<10s zero-ROS-install demo: signed UR5e -> 4-stage gate -> ROS 2 stream -> compliance pack."""
    t0 = time.perf_counter()
    if getattr(args, "tmp", False):
        root = Path(tempfile.mkdtemp(prefix="graft-ros2-demo-")).resolve()
        temp_created = True
    elif args.dir:
        root = Path(args.dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        temp_created = False
    else:
        root = Path("./graft-demo").resolve()
        root.mkdir(parents=True, exist_ok=True)
        temp_created = False
    refusal = _serving_refusal(root) or _check_refusal_now(root)
    if refusal is not None:
        return _say_check_refused(refusal, as_json=bool(getattr(args, "json", False)))

    emb_name = "ur5e"
    organization = "Graft Robotics ROS 2 Demo"
    kid = "demo-ros2-ur5e-1"

    # 1. Scaffold signed UR5e ROBOT.md v1.1 + signing keys (ML-DSA-65 + Ed25519) + gate.yaml + baseline + signed envelope.json
    manifest_doc = {
        "schema_version": "1.1",
        "organization": organization,
        "hardware_safety_boundary": {
            "statement": SAFETY_BOUNDARY_STATEMENT,
            "iso_13850_hardwired_estop_required": True,
            "iso_13849_safety_relay_required": True,
            "software_hold_is_not_estop": True,
        },
        "embodiments": {
            emb_name: {
                "hal_driver": "castor_hal.drivers.ur_rtde",
                "dof": 6,
                "starting_trust_level": TrustLevel.L0_OBSERVE.name,
                "workspace_box_m": {"x": [-0.75, 0.75], "y": [-0.65, 0.65], "z": [0.05, 0.95]},
                "exclusion_boxes_m": [
                    {
                        "name": "cnc_spindle_head",
                        "min": [0.32, -0.25, 0.55],
                        "max": [0.75, 0.25, 0.95],
                    },
                    {
                        "name": "operator_front_aisle",
                        "min": [-0.75, -0.65, 0.05],
                        "max": [-0.50, 0.65, 0.95],
                    },
                ],
                "max_tcp_velocity_mps": 0.50,
                "max_contact_force_n": 60.0,
                "min_bus_voltage_v": 46.0,
                "max_temp_c": 60.0,
                "max_joint_drift_rad": 0.01,
                "max_tcp_drift_mm": 0.10,
                "end_effector": build_end_effector_dict("parallel_2f", persona="ros2"),
            }
        },
    }
    manifest_path = root / "ROBOT.md"
    from .manifest import manifest_lock as _manifest_lock

    with _manifest_lock(root):  # the lock every writer of ROBOT.md holds
        manifest_path.write_text(yaml.safe_dump(manifest_doc, sort_keys=False), encoding="utf-8")
        cfg, emb, _ = _sign_cell_and_envelope(root, manifest_path, emb_name, signing_kid=kid, label="Demo")

    # Scaffold minimal bounded YAML skill so ai_self_evolving_behavior_bounding is PASS (8/8 controls)
    skills_dir = root / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    demo_skill_path = skills_dir / "demo_ur5e_vise_pick.yaml"
    demo_skill_doc = {
        "skill": "demo_ur5e_vise_pick",
        "embodiment": emb_name,
        "trust_level": "L1_ATOMIC_ASSIST",
        "description": "Bounded UR5e vise pick demo skill clearing cnc_spindle_head and operator_front_aisle",
        "steps": [
            {
                "name": "approach_vise_clear",
                "tool": "arm.move_bounded",
                "target_xyz_m": [0.10, 0.00, 0.35],
                "velocity_mps": 0.12,
                "force_n": 15.0,
            },
            {
                "name": "grasp_workpiece",
                "tool": "tool.grip",
                "max_force_n": 25.0,
            },
        ],
    }
    demo_skill_path.write_text(yaml.safe_dump(demo_skill_doc, sort_keys=False), encoding="utf-8")

    # Every demo run starts the cell at L0_OBSERVE. The run below promotes it to L1, so a
    # promotion left over from an earlier run in the same folder would make the L0 case fail.
    (root / ".robot-gate" / "trust_ladder.json").unlink(missing_ok=True)

    # 2. Run 4-stage deterministic gate check (latches signed gate_receipt.json)
    try:
        receipt = run_gate_check(root, cfg, sim_only=True)
    except (CheckBusy, CheckLockUnavailable) as exc:
        return _say_check_refused(_check_refusal(exc, root), as_json=bool(getattr(args, "json", False)))

    # 3. Feed realistic ROS 2 mock command stream through ROS2BoundaryGate (ZERO rclpy required!)
    gate = ROS2BoundaryGate(
        root,
        embodiment=emb_name,
        expected_frame_id="base_link",
        allow_sim_only_receipt=True,
    )
    stream_results: list[dict[str, object]] = []

    # 3a. L0_OBSERVE shadow block (cell starts safely at L0_OBSERVE: 0% physical republish)
    v_shadow = gate.evaluate_pose_stamped(
        {
            "header": {"frame_id": "base_link"},
            "pose": {
                "position": {"x": 0.10, "y": 0.0, "z": 0.35},
                "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 1.0},
            },
        },
        velocity_mps=0.12,
    )
    stream_results.append(
        {
            "scenario": "l0_observe_shadow_block",
            "expected_decision": "DENY",
            "expected_reason_code": "L0_OBSERVE_SHADOW_DENY",
            "matched": (
                v_shadow.decision == "DENY"
                and v_shadow.reason_code == "L0_OBSERVE_SHADOW_DENY"
                and v_shadow.republish_allowed is False
                and v_shadow.shadow_would_allow is True
            ),
            "verdict": v_shadow.to_dict(),
        }
    )

    # Promote Trust Ladder L0_OBSERVE -> L1_ATOMIC_ASSIST (30% bounded speed cap) for live checks
    ladder = TrustLadder(state_path=root / ".robot-gate" / "trust_ladder.json")
    for idx in range(3):
        ladder.record_verified_run(emb_name, f"demo_preflight_{idx}")
    promoted, promo_msg = ladder.promote(emb_name, operator="demo_safety_engineer")

    # 3b. Nominal PoseStamped -> ALLOW (clamped/verified inside workspace)
    v_nominal = gate.evaluate_pose_stamped(
        {
            "header": {"frame_id": "base_link"},
            "pose": {
                "position": {"x": 0.10, "y": 0.0, "z": 0.35},
                "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 1.0},
            },
        },
        velocity_mps=0.12,
    )
    stream_results.append(
        {
            "scenario": "nominal_pose_stamped",
            "expected_decision": "ALLOW",
            "expected_reason_code": "OK",
            "matched": (
                v_nominal.decision == "ALLOW"
                and v_nominal.reason_code == "OK"
                and v_nominal.republish_allowed is True
            ),
            "verdict": v_nominal.to_dict(),
        }
    )

    # 3c. Spindle keep-out violation -> DENY (KEEPOUT_VIOLATION)
    v_keepout = gate.evaluate_pose_stamped(
        {
            "header": {"frame_id": "base_link"},
            "pose": {
                "position": {"x": 0.50, "y": 0.0, "z": 0.72},
                "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 1.0},
            },
        },
        velocity_mps=0.12,
    )
    stream_results.append(
        {
            "scenario": "spindle_keepout_violation",
            "expected_decision": "DENY",
            "expected_reason_code": "KEEPOUT_VIOLATION",
            "matched": (
                v_keepout.decision == "DENY"
                and v_keepout.reason_code == "KEEPOUT_VIOLATION"
                and v_keepout.republish_allowed is False
                and bool(v_keepout.violator and "cnc_spindle_head" in v_keepout.violator)
            ),
            "verdict": v_keepout.to_dict(),
        }
    )

    # 3d. NaN coordinate injection -> fail-closed DENY (NON_FINITE_COMMAND)
    v_nan = gate.evaluate_pose_stamped(
        {
            "header": {"frame_id": "base_link"},
            "pose": {
                "position": {"x": float("nan"), "y": 0.0, "z": 0.35},
                "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 1.0},
            },
        },
        velocity_mps=0.10,
    )
    stream_results.append(
        {
            "scenario": "nan_coordinate_injection",
            "expected_decision": "DENY",
            "expected_reason_code": "NON_FINITE_COMMAND",
            "matched": (
                v_nan.decision == "DENY"
                and v_nan.reason_code == "NON_FINITE_COMMAND"
                and v_nan.republish_allowed is False
            ),
            "verdict": v_nan.to_dict(),
        }
    )

    # 3e. Overspeed Twist -> DENY (TWIST_LINEAR_VELOCITY_EXCEEDED)
    v_overspeed = gate.evaluate_twist(
        {
            "linear": {"x": 0.85, "y": 0.0, "z": 0.0},
            "angular": {"x": 0.0, "y": 0.0, "z": 0.0},
        }
    )
    stream_results.append(
        {
            "scenario": "overspeed_twist",
            "expected_decision": "DENY",
            "expected_reason_code": "TWIST_LINEAR_VELOCITY_EXCEEDED",
            "matched": (
                v_overspeed.decision == "DENY"
                and v_overspeed.reason_code == "TWIST_LINEAR_VELOCITY_EXCEEDED"
                and v_overspeed.republish_allowed is False
            ),
            "verdict": v_overspeed.to_dict(),
        }
    )

    # 4. Verify SHA-256 hash-chained audit ledger
    audit_res = verify_audit_chain(root / cfg.audit_path)

    # 5. Generate & offline-verify ISO 10218:2025 & EU 2023/1230 graft-compliance-pack.zip
    pack = generate_compliance_pack(
        root,
        output_dir=root / ".robot-gate" / "compliance",
        zip_filename=DEFAULT_ZIP_FILENAME,
        organization=organization,
        embodiment=emb_name,
    )
    verify_res = verify_compliance_pack(pack.zip_path)

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    stream_all_matched = all(bool(item["matched"]) for item in stream_results)
    overall_passed = bool(
        receipt.sim_only_passed and promoted and stream_all_matched and audit_res.valid and verify_res.valid
    )

    payload: dict[str, object] = {
        "demo": "ros2_zero_install",
        "passed": overall_passed,
        "elapsed_ms": elapsed_ms,
        "ros2_required": False,
        "hardware_required": False,
        "workspace": str(root),
        "temp_workspace": temp_created,
        "embodiment": emb_name,
        "trust_promotion": {"promoted_to": "L1_ATOMIC_ASSIST", "ok": promoted, "detail": promo_msg},
        "gate_check": {
            "passed": receipt.passed,
            "sim_only_passed": receipt.sim_only_passed,
            "fingerprint": receipt.fingerprint,
            "signature_alg": receipt.signature_alg,
            "stages": [
                {"name": s.name, "status": s.status, "passed": s.passed, "summary": s.summary}
                for s in receipt.stages
            ],
        },
        "ros2_stream": stream_results,
        "audit_chain": {
            "valid": audit_res.valid,
            "record_count": audit_res.record_count,
            "head_hash": audit_res.head_hash,
            "error": audit_res.error,
        },
        "compliance_pack": pack.to_dict(),
        "compliance_verify": verify_res.to_dict(),
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        status_lbl = _c("PASS", "32;1") if overall_passed else _c("FAIL", "31;1")
        gate_lbl = (
            "PASS"
            if receipt.passed
            else ("PRE-FLIGHT SIM OK (Stage 2 hardware_drift: NOT_MEASURED)" if receipt.sim_only_passed else "FAIL")
        )
        print("=" * 76)
        print(f"  Graft Robotics - Zero-ROS-Install Demo (`robot-gate demo --ros2`): {status_lbl}")
        print(f"  Workspace  : {root}  (UR5e, 0 ROS 2 / 0 hardware required, {elapsed_ms} ms)")
        print("=" * 76)
        print(
            f"  [1/4] Signed ROBOT.md + envelope.json & 4-stage gate : "
            f"{gate_lbl} (fp={receipt.fingerprint[:12]}, {receipt.signature_alg})"
        )
        print("  [2/4] ROS 2 Mock Command Stream via ROS2BoundaryGate:")
        for item in stream_results:
            v = item["verdict"]
            assert isinstance(v, dict)
            mark = _c("OK", "32") if item["matched"] else _c("ERR", "31")
            docs_suffix = (
                f" | Docs: {_docs_url_for_reason_code(str(v['reason_code']))}"
                if v.get("decision") == "DENY" and v.get("reason_code")
                else ""
            )
            print(
                f"        [{mark}] {str(item['scenario']):28s} -> {v['decision']:5s} "
                f"({v['reason_code']}, republish={v['republish_allowed']}, kernel={v['kernel']}){docs_suffix}"
            )
        print(
            f"  [3/4] SHA-256 Audit Ledger Verification              : "
            f"{'INTACT' if audit_res.valid else 'TAMPERED'} ({audit_res.record_count} records, head={audit_res.head_hash[:16]})"
        )
        ev_label = str(pack.manifest.get("evidence_status_label", pack.overall_status))
        print(
            f"  [4/4] ISO 10218:2025 / EU 2023/1230 Evidence Pack    : "
            f"{'VERIFIED' if verify_res.valid else 'FAILED'} ({ev_label} · {overall_status_label(pack.overall_status)}, "
            f"{verify_res.files_verified} files verified, 0 private keys)"
        )
        incomplete = explain_incomplete_controls(pack.manifest)
        for ctrl_name, ctrl_status, reason in incomplete:
            print(f"        [{ctrl_status}] {ctrl_name}: {reason}")
        print(f"        ZIP archive : {pack.zip_path}")
        if not rust_kernel_active():
            print(
                "  Optional: add the faster Rust checker with 'uvx --with graft-core robot-gate demo --ros2'."
            )
        print(f"  Safety Boundary: {SAFETY_BOUNDARY_STATEMENT}")
        print("-" * 76)
        for line in _render_ros2_demo_workspace_map():
            print(line)
        print("=" * 76)
        _print_next_actions_footer(root)

        if overall_passed and getattr(args, "serve", False):
            return _cmd_serve(
                argparse.Namespace(
                    dir=str(root),
                    host=getattr(args, "host", "127.0.0.1"),
                    port=getattr(args, "port", DEFAULT_CONSOLE_PORT),
                    open=bool(getattr(args, "open", False)),
                )
            )

    return 0 if overall_passed else 1


def _cmd_bench(args: argparse.Namespace) -> int:
    from robot_gate.bench.server import main_from_args

    return main_from_args(args)


def _cmd_demo(args: argparse.Namespace) -> int:
    """Zero-friction 1-command local demo: Graft Cell Console or `--ros2` zero-ROS-install demo."""
    if getattr(args, "ros2", False):
        return _run_ros2_zero_install_demo(args)
    if not _server_extra_available():
        # The console needs the [server] extra. Run the no-install demo instead of failing.
        print("Running the ROS 2 demo (the local console needs extra packages; see the hint at the end).\n")
        args.ros2 = True
        if not getattr(args, "dir", None):
            args.dir = None
        rc = _run_ros2_zero_install_demo(args)
        print("\n" + SERVER_EXTRA_HINT.format(dir='"./graft-demo"'))
        return rc

    root = Path(args.dir or "./.robot-gate-demo").resolve()
    refusal = _check_refusal_now(root)
    if refusal is not None:
        return _say_check_refused(refusal, as_json=False)
    if not (root / "gate.yaml").exists():
        init_ns = argparse.Namespace(
            dir=str(root),
            preset=args.preset,
            org="Graft Robotics (graftrobotics.ai)",
            kid="demo-local-1",
            sign=True,
            force=True,
        )
        rc = _cmd_init(init_ns)
        if rc != 0:
            return rc
    cfg = GateConfig.load(root / "gate.yaml")
    try:
        run_gate_check(root, cfg, sim_only=True)
    except (CheckBusy, CheckLockUnavailable) as exc:
        return _say_check_refused(_check_refusal(exc, root), as_json=False)
    return _cmd_serve(
        argparse.Namespace(
            dir=str(root),
            host=args.host,
            port=args.port,
            open=bool(getattr(args, "open", False)),
        )
    )


def _cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import RobotGateMCPServer

    root = Path(args.dir).resolve()
    gate_yaml = root / "gate.yaml"
    cfg = GateConfig.load(gate_yaml) if gate_yaml.is_file() else GateConfig()
    RobotGateMCPServer(root, cfg).serve_stdio()
    return 0


def _cmd_devices_scan(args: argparse.Namespace) -> int:
    res = discover_environment_devices(include_local=not args.lan_only, include_lan=not args.local_only)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"Discovered {res['discovered_count']} helpful environment device(s): {res['by_modality']}")
    for d in res["devices"]:
        print(f"  [{d['modality']:13s}] {d['device_id']:22s} ({d['endpoint']}) - {d['robot_benefit']}")
    return 0


def _cmd_packs_list(args: argparse.Namespace) -> int:
    packs = list_skill_packs(robot=args.robot, job=args.job)
    if args.json:
        print(json.dumps(packs, indent=2))
        return 0
    for p in packs:
        print(f"{p['pack_id']:36s} | ~{p['setup_time_min']:2d}m | robots={','.join(p['supported_robots'])} | {p['title']}")
    return 0


def _cmd_packs_install(args: argparse.Namespace) -> int:
    from .gate import CODE_GATE_ALREADY_SERVING, CellFolderServed

    root = Path(args.dir).resolve()
    refusal = _serving_refusal(root)
    if refusal is not None:
        return _say_check_refused(refusal, as_json=bool(args.json))
    try:
        res = install_skill_pack(args.pack_id, Path(args.dir), organization=args.org, sign=bool(args.sign))
    except CellFolderServed as exc:
        return _say_check_refused((CODE_GATE_ALREADY_SERVING, str(exc)), as_json=bool(args.json))
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Installed Skill Pack '{res['pack_id']}' -> {res['workspace']} (~{res['setup_time_min']} min onboarding)")
        print(f"  Envelope: {res['envelope_check']}")
        print(f"  Teach {len(res['datums_to_teach'])} datums in datums.yaml: {', '.join(res['datums_to_teach'])}")
        print(f"  Trust start: {res['starting_trust_level']} | Skills: {', '.join(res['skills_written'])}")
    return 0


def _cmd_onboard(args: argparse.Namespace) -> int:
    refusal = _serving_refusal(Path(args.out).resolve())
    if refusal is not None:
        return _say_check_refused(refusal, as_json=bool(args.json))
    return run_onboard_cli(
        persona=args.persona,
        mode=args.mode,
        quick=bool(args.quick),
        advanced=bool(args.advanced),
        out_dir=args.out,
        organization=args.org,
        robot_name=args.robot_name,
        hand_family=args.hand_family,
        ai_tier=args.ai_tier,
        non_interactive=bool(args.non_interactive),
        probe_hardware=bool(args.probe_hardware),
        with_ros2=bool(getattr(args, "with_ros2", False)),
        as_json=bool(args.json),
    )


_BASELINE_CNC_MACHINES: frozenset[str] = frozenset(
    {
        "haas_vf2",
        "haas_vf3",
        "haas_vf4",
        "haas_umc750",
        "haas_st10",
        "haas_st20",
        "cnc_mill",
        "cnc_lathe",
        "tormach_1100mx",
        "mazak_vcn",
        "okuma_genosm",
        "dmg_mori",
    }
)


def _cmd_set(args: argparse.Namespace) -> int:
    """L0_OBSERVE (nothing moves) / rehearsal verification for RoboCurve Six Easy Tasks (SET)."""
    setup = resolve_arm_setup(args.arm)
    if args.task == "all":
        validations = validate_all_tasks_for_arm(setup)
    else:
        validations = {args.task: validate_set_task_for_arm(args.task, setup)}

    bundle_info: dict[str, str] | None = None
    if args.export_bundle:
        bundle_path = Path(args.export_bundle).resolve()
        bundle = export_set_bundle(setup, out_path=bundle_path)
        bundle_info = {
            "path": str(bundle_path),
            "schema": str(bundle["schema"]),
            "bundle_sha256": str(bundle["bundle_sha256"]),
        }

    all_passed = all(v.preflight_safety_passed for v in validations.values())
    supported_tasks = [tid for tid, v in validations.items() if v.supported_for_live_execution]
    bimanual_required_tasks = [tid for tid, v in validations.items() if not v.supported_for_live_execution]
    engine = next(iter(validations.values())).swept_path_engine

    payload: dict[str, object] = {
        "mode": "L0_OBSERVE_REHEARSAL",
        "motion_executed": False,
        "arm_preset": setup.preset_id,
        "arm_display_name": setup.display_name,
        "bimanual": setup.bimanual,
        "end_effector_family": setup.end_effector.family,
        "engine": engine,
        "task_filter": args.task,
        "tasks_checked": len(validations),
        "all_preflight_passed": all_passed,
        "supported_for_live_execution": supported_tasks,
        "bimanual_required_tasks": bimanual_required_tasks,
        "tasks": {tid: v.to_dict() for tid, v in validations.items()},
        "safety_boundary_statement": SAFETY_BOUNDARY_STATEMENT,
    }
    if bundle_info is not None:
        payload["exported_bundle"] = bundle_info

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        status = _c("PASS", "32;1") if all_passed else _c("FAIL", "31;1")
        print(
            f"robot-gate set [L0_OBSERVE rehearsal]: {status}  "
            f"(arm={setup.preset_id}, tasks={len(validations)}, engine={engine})"
        )
        for tid, v in validations.items():
            mark = _c("PASS", "32") if v.preflight_safety_passed else _c("FAIL", "31")
            print(
                f"  [{mark}] {tid:10s} | margin={v.swept_path_min_margin_m:.4f}m | "
                f"hand={v.hand_hal_verdict.decision} | {v.honesty_verdict}"
            )
        print(
            f"Live-supported on {setup.preset_id}: {len(supported_tasks)}/{len(validations)} "
            f"({', '.join(supported_tasks) if supported_tasks else 'none'})"
        )
        if bimanual_required_tasks:
            print(
                f"Bimanual required (honestly unsupported single-arm): "
                f"{', '.join(bimanual_required_tasks)}"
            )
        if bundle_info is not None:
            print(f"Exported portable SET bundle ({bundle_info['bundle_sha256'][:20]}...) -> {bundle_info['path']}")
        print(f"Safety boundary: {SAFETY_BOUNDARY_STATEMENT}")

    return 0 if all_passed else 1


def _cmd_plan(args: argparse.Namespace) -> int:
    """Deterministic Shop Swarm & CapEx ROI planner (fail-closed validation)."""
    raw_tokens = [tok.strip() for tok in str(args.acquired or "").split(",") if tok.strip()]
    catalog_acquired: list[str] = []
    baseline_machines: list[str] = []
    unknown_tokens: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        if tok in seen:
            continue
        seen.add(tok)
        if tok in SHOP_CATALOG:
            catalog_acquired.append(tok)
        elif tok in _BASELINE_CNC_MACHINES:
            baseline_machines.append(tok)
        else:
            unknown_tokens.append(tok)

    if unknown_tokens:
        print(
            f"error: unknown --acquired item(s): {', '.join(unknown_tokens)}. "
            f"Valid catalog IDs: {', '.join(sorted(SHOP_CATALOG))}; "
            f"baseline CNC machines: {', '.join(sorted(_BASELINE_CNC_MACHINES))}",
            file=sys.stderr,
        )
        return 2

    try:
        shifts = float(args.shifts)
        base_shifts = min(1.0, shifts) if shifts > 0.0 else shifts
        params = ShopParams(
            billing_rate_usd_hr=float(args.hourly_rate),
            base_shifts_per_day=base_shifts,
            target_shifts_per_day=shifts,
            cnc_machine_count=max(1, len(baseline_machines)),
        )
        params.validate()
        board = create_default_shop_swarm()
        planner = ShopProfitabilityPlanner(board=board)
        evaluation = planner.evaluate_shop(catalog_acquired, params)
        rec_report = (
            planner.recommend_next_acquisition(
                catalog_acquired,
                params,
                max_budget_usd=args.budget,
            )
            if args.recommend
            else None
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    payload: dict[str, object] = {
        "baseline_machines": baseline_machines,
        "acquired_catalog_items": catalog_acquired,
        "params": params.to_dict(),
        "budget_usd": args.budget,
        "evaluation": evaluation.to_dict(),
        "disclosure": PLANNING_ESTIMATE_DISCLOSURE,
        "safety_boundary": dict(ISO_13850_SAFETY_BOUNDARY),
    }
    if rec_report is not None:
        payload["recommendation"] = rec_report.to_dict()
        payload["top_recommendation"] = (
            rec_report.top_recommendation.to_dict()
            if rec_report.top_recommendation is not None
            else None
        )
        payload["ranked_candidates"] = [c.to_dict() for c in rec_report.ranked_candidates]

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        owned_desc = ", ".join([*baseline_machines, *catalog_acquired]) or "none (manual baseline)"
        print("robot-gate plan - Shop Swarm & CapEx ROI Planner")
        print(
            f"  Owned:        {owned_desc}\n"
            f"  Parameters:   ${params.billing_rate_usd_hr:,.2f}/hr | "
            f"target {params.target_shifts_per_day:g} shift(s)/day | "
            f"{params.cnc_machine_count} CNC machine(s)"
        )
        print(
            f"  Utilization:  {evaluation.spindle_utilization * 100:.1f}% "
            f"(lights-out={'UNLOCKED' if evaluation.lights_out_unlocked else 'LOCKED'})"
        )
        print(
            f"  Throughput:   {evaluation.parts_per_week:.1f} parts/wk "
            f"(baseline {evaluation.baseline_parts_per_week:.1f})"
        )
        print(
            f"  Economics:    +${evaluation.monthly_revenue_lift:,.2f}/mo rev | "
            f"${evaluation.monthly_net_profit_lift:+,.2f}/mo net profit | "
            f"CapEx=${evaluation.total_capex:,.0f} | "
            f"Payback={evaluation.payback_months if evaluation.payback_months is not None else 'N/A'} mo"
        )
        if evaluation.active_bottlenecks:
            print("  Bottlenecks:")
            for b in evaluation.active_bottlenecks:
                print(f"    - {b}")
        if rec_report is not None:
            budget_label = f"<= ${args.budget:,.0f}" if args.budget is not None else "unbounded"
            print(f"  Recommendations (budget {budget_label}):")
            if not rec_report.ranked_candidates:
                print("    (no unowned catalog assets fit within budget)")
            for c in rec_report.ranked_candidates:
                pb = f"{c.incremental_payback_months} mo" if c.incremental_payback_months is not None else "N/A"
                print(
                    f"    #{c.rank} {c.item_id:20s} | CapEx=${c.capex_usd:8,.0f} | "
                    f"Delta=${c.delta_monthly_net_profit_usd:+8,.2f}/mo | Payback={pb:8s} | {c.name}"
                )
        print(f"  Note: {PLANNING_ESTIMATE_DISCLOSURE}")

    return 0


def _cmd_mcp_config(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    snippet = {
        "mcpServers": {
            "graft-robot-gate": {
                "command": "robot-gate",
                "args": ["mcp", "--dir", str(root)],
            }
        }
    }
    print(json.dumps(snippet, indent=2))
    return 0


class _ShadowTrustLadderProxy:
    """Read-only TrustLadder proxy enforcing L0_OBSERVE (zero physical republish) in `--mode shadow`."""

    def __init__(self, inner: TrustLadder) -> None:
        self._inner = inner

    def get(self, robot_id: str):
        rec = self._inner.get(robot_id)
        return replace(rec, level=TrustLevel.L0_OBSERVE)

    def __getattr__(self, name: str):
        return getattr(self._inner, name)


def _enforce_shadow_mode_on_gate(gate: ROS2BoundaryGate) -> ROS2BoundaryGate:
    """Ensure a `ROS2BoundaryGate` enforces L0_OBSERVE / zero physical republish without mutating disk state."""
    gate.trust_ladder = _ShadowTrustLadderProxy(gate.trust_ladder)  # type: ignore[assignment]
    gate._refresh_trust_ladder_if_changed = lambda: None  # type: ignore[method-assign]
    return gate


def _cmd_ros2_bridge(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    raw_mode = str(getattr(args, "mode", "shadow") or "shadow").lower()
    mode = "enforce" if raw_mode in ("enforce", "live") else "shadow"

    if args.generate_bundle:
        res = generate_ros2_launch_bundle(
            root,
            Path(args.generate_bundle).resolve(),
            embodiment=args.embodiment,
            stack=args.stack,
            frame_id=args.frame_id or "base_link",
        )
        res["mode"] = mode
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(
                f"Generated ROS 2 launch bundle ({res['stack']} / {res['embodiment']} / mode={mode}) "
                f"-> {res['output_dir']}"
            )
            for label, fpath in res["files"].items():
                print(f"  {label:12s}: {fpath}")
            print(f"Safety boundary: {res['safety_boundary']}")
        return 0

    if not rclpy_available():
        suggestions = [
            f'robot-gate ros2-bridge --dir "{root}" --generate-bundle "{root / "ros2"}" --stack {args.stack}',
            "robot-gate demo --ros2",
            "source /opt/ros/<distro>/setup.bash  # On a ROS 2 Humble/Iron/Jazzy host",
        ]
        if mode == "shadow":
            latch_ok = False
            latch_msg = "workspace not initialized (ROBOT.md missing)"
            emb_name = args.embodiment
            if (root / "ROBOT.md").exists():
                try:
                    gate = _enforce_shadow_mode_on_gate(
                        ROS2BoundaryGate(
                            root,
                            embodiment=args.embodiment,
                            expected_frame_id=args.frame_id,
                            allow_sim_only_receipt=True,
                        )
                    )
                    emb_name = gate.active_robot_id
                    latch_ok, latch_msg, _ = gate.validate_latch()
                except Exception as exc:
                    latch_msg = str(exc)

            payload = {
                "ok": True,
                "mode": "shadow",
                "rclpy_available": False,
                "effective_trust_level": TrustLevel.L0_OBSERVE.name,
                "republish_allowed": False,
                "workspace": str(root),
                "embodiment": emb_name,
                "latch_valid": latch_ok,
                "latch_status": latch_msg,
                "guidance": (
                    "ROS 2 `rclpy` is not installed in this Python environment. "
                    "`--mode shadow` enforces L0_OBSERVE (zero physical republish). "
                    "Generate a ROS 2 launch bundle with `--generate-bundle` or run `robot-gate demo --ros2` "
                    "for an immediate zero-ROS-install boundary verification."
                ),
                "suggestions": suggestions,
                "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(
                    "robot-gate ros2-bridge [SHADOW MODE - L0_OBSERVE / ZERO PHYSICAL REPUBLISH]"
                )
                print(
                    "  Notice: ROS 2 `rclpy` is not installed in this environment (no live ROS 2 DDS node started)."
                )
                print(
                    f"  Workspace: {root} (embodiment={emb_name or 'auto'}, latch={'PASS' if latch_ok else 'HOLD'}: {latch_msg})"
                )
                print("  Recommended next steps (no ROS 2 install required):")
                print(f"    1. Emit ROS 2 launch bundle : {suggestions[0]}")
                print(f"    2. Run <10s zero-ROS demo   : {suggestions[1]}")
                print(f"    3. Run live on a ROS 2 host : {suggestions[2]}")
                print(f"  Safety boundary: {SAFETY_BOUNDARY_STATEMENT}")
            return 0

        err_msg = (
            "ROS 2 `rclpy` is not installed; cannot start `--mode enforce` live interceptor. "
            "Source `/opt/ros/<distro>/setup.bash` on a ROS 2 host, emit launch files via "
            "`--generate-bundle`, or run `robot-gate demo --ros2`."
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "mode": mode,
                        "rclpy_available": False,
                        "error": err_msg,
                        "suggestions": suggestions,
                    },
                    indent=2,
                )
            )
        else:
            print(f"error: {err_msg}", file=sys.stderr)
        return 2

    try:
        if mode == "shadow":
            import rclpy as _rclpy  # type: ignore[import-not-found]

            if args.params is not None and Path(args.params).exists():
                ros_cfg = replace(
                    load_ros2_gate_config_from_params(
                        args.params,
                        workspace_dir=root,
                        embodiment=args.embodiment,
                        expected_frame_id=args.frame_id,
                    ),
                    allow_sim_only_receipt=True,
                )
                gate = ROS2BoundaryGate(root, ros_config=ros_cfg)
            else:
                gate = ROS2BoundaryGate(
                    root,
                    embodiment=args.embodiment,
                    expected_frame_id=args.frame_id,
                    allow_sim_only_receipt=True,
                )
            _enforce_shadow_mode_on_gate(gate)
            _rclpy.init()
            gate_node = ROS2GateNode(gate, node_name=args.node_name)
            try:
                _rclpy.spin(gate_node.node)
            except KeyboardInterrupt:
                pass
            finally:
                gate_node.destroy()
                if _rclpy.ok():
                    _rclpy.shutdown()
        else:
            run_ros2_gate_node(
                root,
                embodiment=args.embodiment,
                node_name=args.node_name,
                expected_frame_id=args.frame_id,
                params_file=args.params,
            )
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "mode": mode, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_compliance_pack(args: argparse.Namespace) -> int:
    if args.verify:
        res = verify_compliance_pack(Path(args.verify).resolve(), require_pq=bool(getattr(args, "require_pq", False)))
        if args.json:
            print(json.dumps(res.to_dict(), indent=2))
        elif res.valid:
            print(
                f"[VERIFIED] {res.files_verified} file(s) verified · "
                f"manifest_sha256={res.manifest_sha256} ({res.target})"
            )
        else:
            print(f"[FAILED] Compliance pack verification failed ({res.target}):", file=sys.stderr)
            for err in res.errors:
                print(f"  - {err}", file=sys.stderr)
        return 0 if res.valid else 1

    root = Path(args.dir).resolve()
    out_dir: Path | None = None
    zip_name = args.zip_name or DEFAULT_ZIP_FILENAME
    if args.out:
        out_path = Path(args.out).resolve()
        if out_path.suffix.lower() == ".zip":
            out_dir = out_path.parent
            if not args.zip_name:
                zip_name = out_path.name
        else:
            out_dir = out_path

    try:
        pack = generate_compliance_pack(
            root,
            output_dir=out_dir,
            zip_filename=zip_name,
            organization=args.org,
            embodiment=args.embodiment,
            integrator=_integrator_from_args(args),
            rrn=getattr(args, "rrn", None),
            profile=getattr(args, "profile", None),
            hardware_boundary_path=getattr(args, "boundary", None),
            lang=getattr(args, "lang", "en"),
        )
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(pack.to_dict(), indent=2))
    else:
        ev_label = str(pack.manifest.get("evidence_status_label", pack.overall_status))
        print(
            f"Generated evidence pack for an ISO 10218:2025 & EU 2023/1230 review "
            f"[{ev_label} · {overall_status_label(pack.overall_status)}]"
        )
        incomplete = explain_incomplete_controls(pack.manifest)
        if incomplete:
            print("  Incomplete controls:")
            for ctrl_name, ctrl_status, reason in incomplete:
                print(f"    [{ctrl_status}] {ctrl_name}: {reason}")
        print(f"  ZIP archive : {pack.zip_path}")
        print(f"  Manifest    : {pack.manifest_path} ({pack.manifest_sha256})")
        print(f"  HTML dossier: {pack.dossier_html_path}")
        print(f"  Evidence    : {pack.evidence_count} hashed artifact(s) · 0 private keys bundled")
        if pack.eu_artifacts:
            print(f"  EU Artifacts: {len(pack.eu_artifacts)} file(s) (profile={pack.profile or 'standard'})")
        print(f"  Verify      : robot-gate compliance-pack --verify {pack.zip_path}")
        _print_next_actions_footer(root)
    return 0


def _cmd_phone_serve(args: argparse.Namespace) -> int:
    from .phone_cli import cmd_serve

    return cmd_serve(args)


def _cmd_phone_on(args: argparse.Namespace) -> int:
    from .phone_cli import cmd_on

    return cmd_on(args)


def _cmd_phone_off(args: argparse.Namespace) -> int:
    from .phone_cli import cmd_off

    return cmd_off(args)


def _cmd_phone_status(args: argparse.Namespace) -> int:
    from .phone_cli import cmd_status

    return cmd_status(args)


def _cmd_phone_list(args: argparse.Namespace) -> int:
    from .phone_cli import cmd_list

    return cmd_list(args)


def _cmd_phone_remove(args: argparse.Namespace) -> int:
    from .phone_cli import cmd_remove

    return cmd_remove(args)


def _cmd_phone_pair(args: argparse.Namespace) -> int:
    from .phone_cli import cmd_pair

    return cmd_pair(args)


def _cmd_hold(args: argparse.Namespace) -> int:
    from .golive import cmd_hold

    return cmd_hold(argparse.Namespace(dir=args.hold_dir, gate_port=args.hold_gate_port, reason=args.hold_reason,
                                       json=args.hold_json))


def _cmd_hold_release(args: argparse.Namespace) -> int:
    from .golive import cmd_hold_release

    # `robot-gate hold --dir X release` means the same cell as `robot-gate hold release --dir X`.
    args.dir = args.dir or args.hold_dir
    if args.gate_port == 8785:
        args.gate_port = args.hold_gate_port
    return cmd_hold_release(args)


def _cmd_go_live(args: argparse.Namespace) -> int:
    from .golive import cmd_go_live

    return cmd_go_live(args)


def _cmd_estop_add(args: argparse.Namespace) -> int:
    from .golive import cmd_estop_add

    return cmd_estop_add(args)


def _cmd_stop_means_set(args: argparse.Namespace) -> int:
    from .golive import cmd_stop_means_set

    return cmd_stop_means_set(args)


def _cmd_status(args: argparse.Namespace) -> int:
    from .maintain import cmd_status

    return cmd_status(args)


def _cmd_setup(args: argparse.Namespace) -> int:
    from .maintain import cmd_setup

    return cmd_setup(args)


def _cmd_upgrade(args: argparse.Namespace) -> int:
    from .maintain import cmd_upgrade

    return cmd_upgrade(args)


def _cmd_vault_push(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    res = push_receipt_to_vault(
        root,
        robot_id=args.robot_id,
        cell_name=args.cell_name,
        compliance_standard=args.standard,
        vault_url=args.vault_url,
    )
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    elif res.ok:
        print(
            f"Vault push [{res.status.upper()}]: receipt_id={res.receipt_id} "
            f"sha256={str(res.receipt_sha256 or '')[:16]} retention_until={res.retention_until} "
            f"alerts={len(res.alerts)}"
        )
        for alert in res.alerts:
            print(f"  [{alert.severity.upper()}] {alert.metric}: {alert.message}")
    elif res.offline:
        print(f"Vault push [OFFLINE]: {res.error}")
    else:
        print(f"Vault push [ERROR]: {res.error}", file=sys.stderr)
    return 0 if (res.ok or res.offline) else 1


def _cmd_vault_status(args: argparse.Namespace) -> int:
    res = fetch_vault_status(
        limit=args.limit,
        robot_id=args.robot_id,
        vault_url=args.vault_url,
    )
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    elif res.ok:
        org_name = res.org.get("org_name") or res.org.get("name") or "fleet"
        print(
            f"Vault status [OK] ({org_name}): receipts={len(res.receipts)} "
            f"active_alerts={len(res.alerts)} summary={json.dumps(res.summary)}"
        )
        for alert in res.alerts:
            print(f"  [{alert.severity.upper()}] {alert.robot_id} {alert.metric}: {alert.message}")
    elif res.offline:
        print(f"Vault status [OFFLINE]: {res.error}")
        _print_next_actions_footer(None)
    else:
        print(f"Vault status [ERROR]: {res.error}", file=sys.stderr)
    return 0 if (res.ok or res.offline) else 1


def _cmd_vault_push_changes(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    if getattr(args, "all", False):
        results = push_change_chain_to_vault(
            root,
            robot_id=args.robot_id,
            cell_name=args.cell_name,
            vault_url=args.vault_url,
        )
        if args.json:
            print(json.dumps({"results": [r.to_dict() for r in results]}, indent=2))
        else:
            if not results:
                print("No change records found under .robot-gate/changes/.")
            for r in results:
                if r.ok:
                    print(f"Vault change push [{r.status.upper()}]: seq=#{r.seq} verdict={r.verdict} id={r.change_id}")
                elif r.offline:
                    print(f"Vault change push [OFFLINE]: {r.error}")
                else:
                    print(f"Vault change push [ERROR]: seq=#{r.seq} {r.error}", file=sys.stderr)
        return 0 if all(r.ok or r.offline for r in results) else 1

    res = push_change_to_vault(
        root,
        seq=getattr(args, "seq", None),
        robot_id=args.robot_id,
        cell_name=args.cell_name,
        vault_url=args.vault_url,
    )
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    elif res.ok:
        print(
            f"Vault change push [{res.status.upper()}]: seq=#{res.seq} verdict={res.verdict} "
            f"id={res.change_id} sha256={str(res.record_sha256 or '')[:16]}"
        )
    elif res.offline:
        print(f"Vault change push [OFFLINE]: {res.error}")
    else:
        print(f"Vault change push [ERROR]: {res.error}", file=sys.stderr)
    return 0 if (res.ok or res.offline) else 1


def _cmd_boundary(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    target = Path(args.path).expanduser().resolve() if getattr(args, "path", None) else (root / HARDWARE_BOUNDARY_FILENAME)
    if args.action == "init":
        if target.exists() and not getattr(args, "force", False):
            print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
            return 2
        emb = getattr(args, "embodiment", None) or "so_arm101"
        org = getattr(args, "org", None) or "REPLACE: Manufacturer or System Integrator Legal Name"
        rrn = getattr(args, "rrn", None)
        gate_yaml = root / "gate.yaml"
        if gate_yaml.is_file() and getattr(args, "embodiment", None) is None:
            try:
                cfg = GateConfig.load(gate_yaml)
                if cfg.embodiment:
                    emb = cfg.embodiment
            except Exception:
                pass
        doc = build_hardware_safety_boundary_template(embodiment=emb, organization=org, rrn=rrn)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps({"ok": True, "path": str(target), "boundary": doc}, indent=2))
        else:
            print(f"Wrote hardware safety boundary draft: {target}")
            print("Fill in your certified safety PLC, ISO 13850 E-stop circuit ID, and ISO 13849-1 / SISTEMA reference.")
        return 0

    doc, found_path, errs = load_hardware_safety_boundary(root, getattr(args, "path", None))
    placeholders = find_hardware_boundary_placeholders(doc) if doc is not None else []
    is_draft = bool(placeholders)
    strict = bool(getattr(args, "strict", False))
    if strict and is_draft:
        errs = [*errs, f"unfilled draft template placeholders: {', '.join(placeholders[:6])}"]
    valid = doc is not None and len(errs) == 0
    if args.json:
        print(
            json.dumps(
                {
                    "valid": valid,
                    "present": doc is not None,
                    "is_draft_template": is_draft,
                    "placeholder_fields": placeholders,
                    "path": str(found_path) if found_path else None,
                    "errors": errs,
                    "boundary": doc,
                },
                indent=2,
            )
        )
    elif valid and is_draft:
        print(
            f"Hardware safety boundary DRAFT TEMPLATE ({found_path}): software_pl_sil_credit=0, "
            f"status={doc.get('status')} (replace placeholders before commissioning: {', '.join(placeholders[:4])})"
        )
    elif valid:
        print(f"Hardware safety boundary OK ({found_path}): software_pl_sil_credit=0, status={doc.get('status')}")
    elif doc is None and not errs:
        print(f"Hardware safety boundary not found in {root}. Run `robot-gate boundary init --dir {root}`.", file=sys.stderr)
    else:
        print(f"Hardware safety boundary INVALID ({found_path or args.path}):", file=sys.stderr)
        for err in errs:
            print(f"  - {err}", file=sys.stderr)
    return 0 if valid else 1


def _cmd_cra(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    if args.cra_action == "hardening-check":
        report = run_cra_hardening_check(root, bind_host=getattr(args, "bind_host", "127.0.0.1"))
        if args.json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            mark = _c("PASS", "32;1") if report.passed else _c("FAIL", "31;1")
            print(f"robot-gate cra hardening-check: {mark} ({root})")
            for chk in report.checks:
                print(f"  [{chk.status:4s}] {chk.id} ({chk.clause}): {chk.summary}")
                if chk.remediation:
                    print(f"         -> {chk.remediation}")
        return 0 if report.passed else 1

    # cra sbom
    out_dir = Path(args.out).expanduser().resolve() if getattr(args, "out", None) else (root / ".robot-gate" / "sbom")
    out_dir.mkdir(parents=True, exist_ok=True)
    gate_yaml = root / "gate.yaml"
    cfg = GateConfig.load(gate_yaml) if gate_yaml.is_file() else GateConfig()
    emb = cfg.embodiment or "unknown"
    cdx = generate_cyclonedx_sbom(root, embodiment=emb)
    spdx = generate_spdx_sbom(root, embodiment=emb)
    vex = generate_openvex_doc(root, embodiment=emb, cdx_sbom=cdx)
    cdx_p = out_dir / "bom.cdx.json"
    spdx_p = out_dir / "bom.spdx.json"
    vex_p = out_dir / "vex.openvex.json"
    cdx_p.write_text(json.dumps(cdx, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    spdx_p.write_text(json.dumps(spdx, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    vex_p.write_text(json.dumps(vex, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = {
        "ok": True,
        "output_dir": str(out_dir),
        "files": {"cyclonedx": str(cdx_p), "spdx": str(spdx_p), "openvex": str(vex_p)},
        "components_count": len(cdx["components"]),
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Generated CRA SBOM + OpenVEX ({len(cdx['components'])} components) in {out_dir}")
        print(f"  CycloneDX 1.6: {cdx_p}")
        print(f"  SPDX 2.3     : {spdx_p}")
        print(f"  OpenVEX 0.2.0: {vex_p}")
    return 0


def _cmd_evidence_export(args: argparse.Namespace) -> int:
    if getattr(args, "verify", None):
        ver = verify_pld_evidence_bundle(
            Path(args.verify).expanduser().resolve(),
            public_key_path=getattr(args, "pubkey", None),
            require_pq=bool(getattr(args, "require_pq", False)),
        )
        if args.json:
            print(json.dumps(ver.to_dict(), indent=2))
        elif ver.valid:
            print(
                f"[VERIFIED] PLD evidence bundle OK: {ver.entry_count} entry/entries, "
                f"{ver.redacted_field_count} redacted field(s), head={str(ver.head_content_sha256 or '')[:16]}"
            )
        else:
            print("[FAILED] PLD evidence bundle verification failed:", file=sys.stderr)
            for err in ver.errors:
                print(f"  - {err}", file=sys.stderr)
        return 0 if ver.valid else 1

    root = Path(args.dir).resolve()
    out_p = Path(args.out).expanduser().resolve() if getattr(args, "out", None) else (root / ".robot-gate" / "pld_evidence_bundle.json")
    bundle = export_pld_evidence_bundle(
        root,
        since=getattr(args, "since", None),
        until=getattr(args, "until", None),
        redact_secrets=bool(getattr(args, "redact_secrets", False)),
        redact_fields=getattr(args, "redact_field", None) or None,
        witness_path=getattr(args, "witness", None),
        output_path=out_p,
    )
    if args.json:
        print(json.dumps({"ok": True, "path": str(out_p), "bundle": bundle}, indent=2))
    else:
        print(
            f"Exported PLD (EU) 2024/2853 evidence bundle: {out_p} "
            f"({len(bundle['entries'])} entry/entries, redacted_fields={bundle['redacted_field_count']})"
        )
    return 0


def _cmd_spoc(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    action = args.spoc_action
    if action == "claim":
        if not getattr(args, "holder", None):
            print("error: --holder is required for `robot-gate spoc claim`", file=sys.stderr)
            return 2
        try:
            doc = claim_spoc_lease(
                root,
                args.holder,
                actor=getattr(args, "by", None) or "operator",
                ttl_s=int(getattr(args, "ttl_s", 3600)),
                reason=getattr(args, "reason", None) or "",
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(doc, indent=2))
        else:
            print(f"SPOC lease CLAIMED by '{doc['holder']}' (actor={doc['actor']}, expires={doc['expires_at_utc']})")
        return 0

    if action == "release":
        doc = release_spoc_lease(
            root,
            actor=getattr(args, "by", None) or "operator",
            reason=getattr(args, "reason", None) or "",
        )
        if args.json:
            print(json.dumps(doc, indent=2))
        else:
            print(f"SPOC lease RELEASED (actor={doc['actor']})")
        return 0

    requester = getattr(args, "requester", None) or "ai_planner"
    res = check_spoc_authority(root, requester=requester)
    lease_doc, _ = load_spoc_lease(root)
    if args.json:
        print(json.dumps({**res.to_dict(), "lease": lease_doc}, indent=2))
    else:
        mark = _c("ALLOWED", "32;1") if res.allowed else _c("DENIED", "31;1")
        print(f"SPOC status for '{res.requester}': {mark} ({res.reason})")
    return 0 if res.allowed else 1


def _run_eu_doc_cmd(args: argparse.Namespace, generator: Any, header: str, path_labels: tuple[tuple[str, str], ...]) -> int:
    root = Path(args.dir).resolve()
    out_dir = Path(args.out).expanduser().resolve() if getattr(args, "out", None) else None
    try:
        res = generator(
            root,
            output_dir=out_dir,
            lang=getattr(args, "lang", "en"),
            organization=getattr(args, "org", None),
            embodiment=getattr(args, "embodiment", None),
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"ok": True, **res.to_dict()}, indent=2))
    else:
        print(f"{header} ({res.lang.upper()}):")
        for lbl, attr in path_labels:
            print(f"  {lbl}: {getattr(res, attr)}")
    return 0


def _cmd_eu_shadow_report(args: argparse.Namespace) -> int:
    return _run_eu_doc_cmd(
        args,
        generate_eu_shadow_report,
        "Generated 48h L0 OBSERVE shadow-trial report",
        (("JSON", "json_path"), ("HTML", "html_path"), ("MD  ", "md_path")),
    )


def _cmd_digital_instructions(args: argparse.Namespace) -> int:
    return _run_eu_doc_cmd(
        args,
        generate_digital_instructions,
        "Generated EU MR Art. 10(7) Digital Boundary Instructions",
        (("MD  ", "md_path"), ("HTML", "html_path")),
    )


_CONNECT_CLOUD_CLIENTS: frozenset[str] = frozenset({"claude", "antigravity", "codex", "gemini", "cursor"})

_CONNECT_CLIENTS: dict[str, dict[str, str]] = {
    "claude": {
        "label": "Claude Code",
        "config_filename": ".mcp.json",
        "transport": "MCP plugin 0.6.1 (30 tools, 9 playbooks) + robot-gate 0.5.1 (23 OSS MCP tools)",
    },
    "antigravity": {
        "label": "Google Antigravity",
        "config_filename": "mcp_config.json",
        "transport": "Side-Pane MCP App Workbench 0.6.1 (30 tools, 9 playbooks)",
    },
    "codex": {
        "label": "OpenAI Codex CLI",
        "config_filename": "codex-config.toml",
        "transport": "Codex MCP Server (~/.codex/config.toml)",
    },
    "gemini": {
        "label": "Gemini CLI",
        "config_filename": "gemini-extension.json",
        "transport": "Gemini CLI Extension + robot-gate 0.5.1 MCP",
    },
    "cursor": {
        "label": "Cursor",
        "config_filename": "cursor-mcp.json",
        "transport": "Cursor MCP Server (.cursor/mcp.json) + robot-gate 0.5.1",
    },
    "mlx": {
        "label": "Apple Silicon MLX (Air-Gapped LAN)",
        "config_filename": "mlx-client-config.json",
        "transport": "Local OpenAI-Compatible mlx_lm.server ($0/mo LAN)",
    },
    "gemma4": {
        "label": "Google Gemma 4 / Ollama (Air-Gapped)",
        "config_filename": "gemma4-ollama-config.json",
        "transport": "Local Ollama Gemma 4 Multimodal + MCP ($0/mo LAN)",
    },
}

_CONNECT_ROBOTS: dict[str, dict[str, object]] = {
    "ros2": {
        "label": "ROS 2 / MoveIt 2 Arm",
        "embodiment": "ros2_arm",
        "preset": "ur5e",
        "hal_driver": "castor_hal.drivers.ros2_moveit2",
        "ros2_stack": "moveit2",
        "hand_family": "parallel_2f",
        "persona": "ros2",
    },
    "ur5e": {
        "label": "Universal Robots UR5e",
        "embodiment": "ur5e",
        "preset": "ur5e",
        "hal_driver": "castor_hal.drivers.ur_rtde",
        "ros2_stack": "ur",
        "hand_family": "parallel_2f",
        "persona": "ros2",
    },
    "fr5": {
        "label": "FAIRINO FR5",
        "embodiment": "fairino_fr5",
        "preset": "fairino-fr5",
        "hal_driver": "castor_hal.drivers.fairino_fr5",
        "ros2_stack": "fr5",
        "hand_family": "parallel_2f",
        "persona": "cnc",
    },
    "xarm6": {
        "label": "xArm 6",
        "embodiment": "xarm6",
        "preset": "xarm6",
        "hal_driver": "castor_hal.drivers.ufactory_xarm",
        "ros2_stack": "xarm",
        "hand_family": "parallel_2f",
        "persona": "lab",
    },
    "soarm101": {
        "label": 'SO-ARM101 ("Bob")',
        "embodiment": "so_arm101",
        "preset": "so-arm101",
        "hal_driver": "castor_hal.drivers.feetech_sts3215",
        "ros2_stack": "moveit2",
        "hand_family": "parallel_2f",
        "persona": "benchtop",
    },
    "asimov1": {
        "label": "Asimov 1 Humanoid",
        "embodiment": "asimov_1",
        "preset": "asimov-1",
        "hal_driver": "castor_hal.drivers.menlo_asimov_radxa_pi5",
        "ros2_stack": None,
        "hand_family": "dexterous_5f",
        "persona": "oem",
    },
    "microduck": {
        "label": microduck_facts.CONNECT_LABEL,
        "embodiment": "microduck",
        "preset": "microduck",
        "hal_driver": "castor.drivers.microduck_driver",
        "ros2_stack": None,
        "hand_family": "none",
        "persona": "biped",
    },
}

_CONNECT_ENVIRONMENTS: dict[str, dict[str, object]] = {
    "lab": {
        "label": "Lab Bench / Desk",
        "max_velocity_cap_mps": 0.30,
        "max_force_cap_n": 25.0,
        "exclusions": [
            {"name": "table_surface_keepout", "min": [-0.60, -0.60, -0.25], "max": [0.60, 0.60, 0.00]},
            {"name": "operator_bench_front", "min": [-0.85, -0.70, 0.00], "max": [-0.55, 0.70, 1.10]},
        ],
    },
    "industrial": {
        "label": "Industrial CNC / Workcell",
        "max_velocity_cap_mps": 0.50,
        "max_force_cap_n": 60.0,
        "exclusions": [
            {"name": "cnc_spindle_head", "min": [0.32, -0.25, 0.55], "max": [0.85, 0.25, 1.15]},
            {"name": "operator_front_aisle", "min": [-0.85, -0.75, 0.00], "max": [-0.52, 0.75, 1.25]},
        ],
    },
    "warehouse": {
        "label": "Warehouse / Mobile Zone",
        "max_velocity_cap_mps": 0.40,
        "max_force_cap_n": 45.0,
        "exclusions": [
            {"name": "human_pedestrian_aisle", "min": [-0.85, -0.80, 0.00], "max": [-0.48, 0.80, 1.40]},
            {"name": "racking_clearance_keepout", "min": [0.45, -0.70, 0.00], "max": [0.95, 0.70, 1.40]},
        ],
    },
}


def _render_connect_client_config(
    *,
    client: str,
    workspace_dir: Path,
    embodiment: str,
    robot_label: str,
    env_label: str,
    airgapped: bool,
    vault_enabled: bool,
) -> tuple[str, str]:
    ws_str = str(workspace_dir)
    if client == "claude":
        doc = {
            "mcpServers": {
                "graft-robotics": {
                    "command": "robot-gate",
                    "args": ["mcp", "--dir", ws_str],
                    "env": {
                        "GRAFT_PLUGIN_VERSION": "0.5.0",
                        "GRAFT_TRUST_START": "L0_OBSERVE",
                        "GRAFT_AIRGAPPED": "0",
                    },
                }
            },
            "_graft_meta": {
                "plugin": "graft-robotics@robotregistryfoundation",
                "version": "0.5.0",
                "tools": 19,
                "playbooks": 7,
                "robot": robot_label,
                "environment": env_label,
                "vault_opt_in": vault_enabled,
                "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            },
        }
        return ".mcp.json", json.dumps(doc, indent=2) + "\n"

    if client == "antigravity":
        doc = {
            "mcpServers": {
                "graft-robotics": {
                    "command": "robot-gate",
                    "args": ["mcp", "--dir", ws_str],
                    "env": {
                        "GRAFT_CELL_URL": f"http://127.0.0.1:{DEFAULT_CONSOLE_PORT}",
                        "GRAFT_PLUGIN_VERSION": "0.5.0",
                        "GRAFT_TRUST_START": "L0_OBSERVE",
                    },
                }
            },
            "workbench": {
                "app": "graft-robotics",
                "version": "0.5.0",
                "robot": robot_label,
                "environment": env_label,
                "vault_opt_in": vault_enabled,
            },
        }
        return "mcp_config.json", json.dumps(doc, indent=2) + "\n"

    if client == "codex":
        ws_toml = json.dumps(ws_str)
        text = (
            "# Graft Robotics MCP Server for OpenAI Codex CLI (~/.codex/config.toml)\n"
            f"# Robot: {robot_label} | Environment: {env_label} | MCP v0.5.0 | Starting Tier: L0_OBSERVE\n"
            "[mcp_servers.graft_robotics]\n"
            'command = "robot-gate"\n'
            f'args = ["mcp", "--dir", {ws_toml}]\n'
            "\n"
            "[mcp_servers.graft_robotics.env]\n"
            'GRAFT_PLUGIN_VERSION = "0.5.0"\n'
            'GRAFT_TRUST_START = "L0_OBSERVE"\n'
        )
        return "codex-config.toml", text

    if client == "gemini":
        doc = {
            "name": "graft-robotics",
            "version": "0.5.1",
            "description": f"Deterministic L0 OBSERVE pre-flight safety boundary for {robot_label} ({env_label})",
            "mcpServers": {
                "graft_robotics": {
                    "command": "robot-gate",
                    "args": ["mcp", "--dir", ws_str],
                }
            },
            "contextFileName": "FIRST_PROMPT.md",
        }
        return "gemini-extension.json", json.dumps(doc, indent=2) + "\n"

    if client == "cursor":
        doc = {
            "mcpServers": {
                "graft-robotics": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", ws_str],
                    "env": {
                        "GRAFT_STARTING_TRUST_LEVEL": "L0_OBSERVE",
                    },
                }
            },
            "_meta": {
                "client": "cursor",
                "target_path": ".cursor/mcp.json",
                "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            },
        }
        return "cursor-mcp.json", json.dumps(doc, indent=2) + "\n"

    # Local air-gapped LLM configs: mlx (Apple Silicon) or gemma4 (Ollama)
    if client == "mlx":
        filename = "mlx-client-config.json"
        llm_backend = {
            "provider": "apple_silicon_mlx",
            "base_url": f"http://127.0.0.1:{DEFAULT_OLLAMA_PORT}/v1",
            "model": "mlx-community/gemma-4-e4b-it-4bit",
            "launch_command": (
                f"mlx_lm.server --model mlx-community/gemma-4-e4b-it-4bit "
                f"--host 127.0.0.1 --port {DEFAULT_OLLAMA_PORT}"
            ),
        }
    else:
        filename = "gemma4-ollama-config.json"
        llm_backend = {
            "provider": "ollama_gemma4",
            "base_url": f"http://127.0.0.1:{DEFAULT_OLLAMA_PORT}",
            "model": "gemma4:e4b-it-qat",
            "launch_command": "ollama run gemma4:e4b-it-qat",
        }
    doc = {
        "mode": "airgapped_lan" if airgapped else "local_lan",
        "itar_ear_cloud_disabled": airgapped,
        "vault_disabled": True if airgapped else (not vault_enabled),
        "llm_backend": llm_backend,
        "mcp_server": {"command": "robot-gate", "args": ["mcp", "--dir", ws_str]},
        "embodiment": embodiment,
        "starting_trust_level": "L0_OBSERVE",
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    return filename, json.dumps(doc, indent=2) + "\n"


def _render_connect_script(
    *,
    client: str,
    robot: str,
    env_key: str,
    workspace_dir: Path,
    embodiment: str,
    ros2_stack: str | None,
    config_filename: str,
    airgapped: bool,
    vault_enabled: bool,
) -> str:
    q_ws = shlex.quote(str(workspace_dir))
    q_ros2 = shlex.quote(str(workspace_dir / "ros2"))
    q_zip = shlex.quote(str(workspace_dir / "artifacts" / "graft-compliance-pack.zip"))
    q_cfg = shlex.quote(str(workspace_dir / config_filename))
    q_emb = shlex.quote(embodiment)

    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"# Graft Robotics 1-Command Connect Script ({client} -> {robot} / {env_key})",
        "# Starting Tier: L0_OBSERVE (0% physical motor actuation until verified & graduated)",
        "# Mandatory Safety Boundary (ISO 13850 / ISO 13849-1): software pre-flight boundary only;",
        "# claims zero PL/SIL safety credit and NEVER replaces a hardwired physical E-stop.",
        "",
        f"WORKSPACE_DIR={q_ws}",
        'mkdir -p "$WORKSPACE_DIR/artifacts"',
        "",
    ]

    if airgapped:
        lines.extend(
            [
                "# 1. ITAR / Air-Gapped Offline Install (strictly zero cloud downloads or phone-home)",
                'if [ -d "$WORKSPACE_DIR/wheelhouse" ]; then',
                '  uv pip install --no-index --find-links "$WORKSPACE_DIR/wheelhouse" robot-md bounded-embodiment robot-md-gateway castor-hal "robot-gate[server]" graft-core || \\',
                '    uv pip install --no-index --find-links "$WORKSPACE_DIR/wheelhouse" robot-md bounded-embodiment robot-md-gateway castor-hal "robot-gate[server]"',
                "fi",
                "unset GRAFT_VAULT_API_KEY || true",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "# 1. Install published PyPI RRF tools (exposes robot-md-gateway + robot-md) & robot-gate[server]",
                "if ! command -v robot-md-gateway >/dev/null 2>&1; then",
                "  uv tool install --upgrade robot-md-gateway --with bounded-embodiment --with castor-hal --with robot-md --with-executables-from robot-md",
                "fi",
                "if ! command -v robot-gate >/dev/null 2>&1; then",
                '  uv tool install --upgrade "robot-gate[server]"',
                "fi",
                "",
            ]
        )

    lines.extend(
        [
            "# 2. Verify signed ROBOT.md & run 4-stage deterministic pre-flight gate in L0_OBSERVE",
            'robot-gate check --dir "$WORKSPACE_DIR" --sim-only',
            "",
        ]
    )

    if ros2_stack is not None:
        q_stack = shlex.quote(ros2_stack)
        lines.extend(
            [
                "# 3. Refresh ROS 2 / MoveIt 2 pre-flight boundary launch bundle",
                f'robot-gate ros2-bridge --dir "$WORKSPACE_DIR" --generate-bundle {q_ros2} --stack {q_stack} --embodiment {q_emb}',
                "",
            ]
        )

    lines.extend(
        [
            "# 4. Generate & offline-verify ISO 10218:2025 / EU 2023/1230 compliance dossier ZIP (0 private keys)",
            f'robot-gate compliance-pack --dir "$WORKSPACE_DIR" --out {q_zip}',
            f'robot-gate compliance-pack --verify {q_zip}',
            "",
        ]
    )

    if vault_enabled and not airgapped:
        lines.extend(
            [
                "# 5. Opt-In Cloudflare D1 Fleet Receipt Vault push (skips offline if GRAFT_VAULT_API_KEY unset)",
                'if [ -n "${GRAFT_VAULT_API_KEY:-}" ]; then',
                '  robot-gate vault push --dir "$WORKSPACE_DIR"',
                "else",
                '  echo "[graft] GRAFT_VAULT_API_KEY unset - staying 100% offline (zero phone-home)."',
                "fi",
                "",
            ]
        )

    if not airgapped:
        lines.extend(
            [
                "# 6. Cloudflare Workers/Pages CI Gate hook (Zero GitHub Actions):",
                f'echo "Cloudflare CI Hook: WORKSPACE_DIR={q_ws} ./robot-gate/ci/cloudflare-build.sh"',
            ]
        )
    else:
        if client == "mlx":
            lines.append('echo "Start Air-Gapped Apple MLX LAN server: mlx_lm.server --model mlx-community/gemma-4-e4b-it-4bit --host 127.0.0.1 --port 11434"')
        else:
            lines.append('echo "Start Air-Gapped Gemma 4 / Ollama server: ollama run gemma4:e4b-it-qat"')

    lines.extend(
        [
            f'echo "Client config ready: {q_cfg}"',
            'echo "First L0 OBSERVE prompt ready: $WORKSPACE_DIR/FIRST_PROMPT.md"',
            'echo "Start local MCP stdio gate: robot-gate mcp --dir \\"$WORKSPACE_DIR\\""',
        ]
    )
    return "\n".join(lines) + "\n"


def _render_first_prompt(
    *,
    client_label: str,
    robot_label: str,
    env_label: str,
    embodiment: str,
    workspace_dir: Path,
    airgapped: bool,
    vault_enabled: bool,
) -> str:
    mode_note = (
        "Air-Gapped LAN / ITAR-EAR mode (zero cloud calls, zero Vault uploads)."
        if airgapped
        else (
            "Opt-in Cloudflare D1 Fleet Vault enabled (requires GRAFT_VAULT_API_KEY)."
            if vault_enabled
            else "100% Offline Local Core (zero phone-home)."
        )
    )
    return (
        f"# First L0 OBSERVE Prompt: {client_label} -> {robot_label}\n\n"
        f"> **Environment:** {env_label} (`{embodiment}`)  \n"
        f"> **Mode:** {mode_note}  \n"
        f"> **Safety Boundary (ISO 13850 / ISO 13849-1):** {SAFETY_BOUNDARY_STATEMENT}\n\n"
        "Paste this prompt directly into your AI client after loading the generated MCP config:\n\n"
        "```text\n"
        f"You are connected to my {robot_label} cell in {env_label} through the Graft Robotics pre-flight safety gate.\n"
        f"Workspace directory: {workspace_dir}\n"
        "Stay strictly in L0_OBSERVE (0% physical motor actuation). Do NOT command or unlock any motor.\n\n"
        "Run these read-only checks in order and report a concise summary:\n"
        "1. Read ROBOT.md and confirm the signed workspace bounds, exclusion keep-outs, velocity/force limits, and ISO 13850 hardwired E-stop requirement.\n"
        "2. Check available read-only sensors / environment devices without commanding motion.\n"
        "3. Run a zero-motion L0 swept-path simulation check for one nominal target inside bounds and one deliberately out-of-bounds keep-out target, confirming ALLOW vs DENY.\n"
        "4. Verify gate_receipt.json and check the ISO 10218:2025 / EU 2023/1230 evidence pack.\n"
        "5. Wait for my explicit physical E-stop verification before proposing any L1_ATOMIC promotion.\n"
        "```\n"
    )


def _cmd_connect(args: argparse.Namespace) -> int:
    """Generate MCP/ROS 2 client integration kit (`robot-gate connect`)."""
    client = str(args.client)
    robot = str(args.robot)
    env_key = str(args.env)
    airgapped = bool(args.airgapped)

    if airgapped and client in _CONNECT_CLOUD_CLIENTS:
        err = (
            f"--airgapped (ITAR/EAR offline mode) prohibits cloud LLM client '{client}'. "
            "Use --client mlx or --client gemma4 for 100% air-gapped LAN operation."
        )
        if args.json:
            print(json.dumps({"ok": False, "error": err}, indent=2))
        else:
            print(f"error: {err}", file=sys.stderr)
        return 2

    vault_enabled = bool(args.vault) and (not airgapped)
    root = Path(args.out).resolve()
    refusal = _serving_refusal(root) or _check_refusal_now(root)
    if refusal is not None:
        return _say_check_refused(refusal, as_json=bool(args.json))
    root.mkdir(parents=True, exist_ok=True)

    client_meta = _CONNECT_CLIENTS[client]
    robot_meta = _CONNECT_ROBOTS[robot]
    env_meta = _CONNECT_ENVIRONMENTS[env_key]

    preset_key = str(robot_meta["preset"])
    emb_name = str(robot_meta["embodiment"])
    base_preset = dict(PRESET_EMBODIMENTS[preset_key])
    max_vel = min(float(base_preset["max_tcp_velocity_mps"]), float(env_meta["max_velocity_cap_mps"]))
    max_force = min(float(base_preset["max_contact_force_n"]), float(env_meta["max_force_cap_n"]))

    # Merge preset + environment exclusions cleanly (deduplicated by name)
    exclusions: list[dict[str, object]] = []
    seen_ex: set[str] = set()
    for ex in list(base_preset.get("exclusion_boxes_m", [])) + list(env_meta["exclusions"]):  # type: ignore[arg-type]
        ex_name = str(ex["name"])
        if ex_name not in seen_ex:
            seen_ex.add(ex_name)
            exclusions.append(dict(ex))

    manifest_doc: dict[str, object] = {
        "schema_version": "1.1",
        "organization": str(args.org),
        "connect_profile": {
            "client": client,
            "robot": robot,
            "environment": env_key,
            "airgapped": airgapped,
            "vault_opt_in": vault_enabled,
        },
        "hardware_safety_boundary": {
            "statement": SAFETY_BOUNDARY_STATEMENT,
            "iso_13850_hardwired_estop_required": True,
            "iso_13849_safety_relay_required": True,
            "software_hold_is_not_estop": True,
        },
    }
    emb_entry: dict[str, Any] = {
        "hal_driver": str(robot_meta["hal_driver"]),
        "dof": int(base_preset["dof"]),
        "starting_trust_level": TrustLevel.L0_OBSERVE.name,
        "workspace_box_m": base_preset["workspace_box_m"],
        "exclusion_boxes_m": exclusions,
        "max_tcp_velocity_mps": max_vel,
        "max_contact_force_n": max_force,
        "min_bus_voltage_v": float(base_preset["min_bus_voltage_v"]),
        "max_temp_c": float(base_preset["max_temp_c"]),
        "max_joint_drift_rad": float(base_preset["max_joint_drift_rad"]),
        "max_tcp_drift_mm": float(base_preset["max_tcp_drift_mm"]),
    }
    hand_fam = str(robot_meta.get("hand_family") or "").strip().lower()
    if hand_fam and hand_fam != "none":
        emb_entry["end_effector"] = build_end_effector_dict(
            hand_fam,
            persona=str(robot_meta["persona"]),
        )
    if robot == "microduck":
        emb_entry["allowed_tools"] = [
            "status.report",
            "biped.state",
            "camera.observe",
            "map.segment_zones",
            "biped.walk_waypoint_bounded",
            "biped.hold",
            "biped.estop",
        ]
    manifest_doc["embodiments"] = {emb_name: emb_entry}

    manifest_path = root / "ROBOT.md"
    from .manifest import manifest_lock as _manifest_lock

    with _manifest_lock(root):  # the lock every writer of ROBOT.md holds
        manifest_path.write_text(yaml.safe_dump(manifest_doc, sort_keys=False), encoding="utf-8")
        cfg, emb, envelope_path = _sign_cell_and_envelope(
            root, manifest_path, emb_name, signing_kid=f"connect-{robot}-1", label="Generated"
        )

    # Initialize Trust Ladder explicitly in L0_OBSERVE
    TrustLadder(state_path=root / ".robot-gate" / "trust_ladder.json").get(emb_name)

    # Run offline sim-only pre-flight check to latch the initial signed receipt
    try:
        receipt = run_gate_check(root, cfg, sim_only=True)
    except (CheckBusy, CheckLockUnavailable) as exc:
        return _say_check_refused(_check_refusal(exc, root), as_json=bool(args.json))

    # Emit ROS 2 launch bundle for ROS 2 / arm targets
    ros2_stack = robot_meta["ros2_stack"]
    ros2_files: dict[str, str] | None = None
    if ros2_stack is not None:
        ros2_bundle = generate_ros2_launch_bundle(
            root,
            root / "ros2",
            embodiment=emb_name,
            stack=str(ros2_stack),
            frame_id="base_link",
        )
        ros2_files = dict(ros2_bundle["files"])

    # Emit tailored AI client config
    config_filename, config_text = _render_connect_client_config(
        client=client,
        workspace_dir=root,
        embodiment=emb_name,
        robot_label=str(robot_meta["label"]),
        env_label=str(env_meta["label"]),
        airgapped=airgapped,
        vault_enabled=vault_enabled,
    )
    config_path = root / config_filename
    config_path.write_text(config_text, encoding="utf-8")

    # Emit executable connect-graft.sh with strict shlex.quote escaping
    script_text = _render_connect_script(
        client=client,
        robot=robot,
        env_key=env_key,
        workspace_dir=root,
        embodiment=emb_name,
        ros2_stack=str(ros2_stack) if ros2_stack is not None else None,
        config_filename=config_filename,
        airgapped=airgapped,
        vault_enabled=vault_enabled,
    )
    script_path = root / "connect-graft.sh"
    script_path.write_text(script_text, encoding="utf-8")
    script_path.chmod(script_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    # Emit plain-English FIRST_PROMPT.md
    prompt_text = _render_first_prompt(
        client_label=client_meta["label"],
        robot_label=str(robot_meta["label"]),
        env_label=str(env_meta["label"]),
        embodiment=emb_name,
        workspace_dir=root,
        airgapped=airgapped,
        vault_enabled=vault_enabled,
    )
    prompt_path = root / "FIRST_PROMPT.md"
    prompt_path.write_text(prompt_text, encoding="utf-8")

    payload: dict[str, object] = {
        "ok": bool(receipt.sim_only_passed),
        "client": client,
        "client_label": client_meta["label"],
        "robot": robot,
        "robot_label": str(robot_meta["label"]),
        "embodiment": emb_name,
        "environment": env_key,
        "environment_label": str(env_meta["label"]),
        "starting_trust_level": TrustLevel.L0_OBSERVE.name,
        "airgapped": airgapped,
        "vault_enabled": vault_enabled,
        "workspace": str(root),
        "gate_check_passed": receipt.passed,
        "gate_check_sim_only_passed": receipt.sim_only_passed,
        "files": {
            "connect_script": str(script_path),
            "client_config": str(config_path),
            "manifest": str(manifest_path),
            "envelope": str(envelope_path),
            "first_prompt": str(prompt_path),
            "ros2_bundle": ros2_files,
        },
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        gate_state = (
            "PASS"
            if receipt.passed
            else ("SIM_OK (Stage 2 NOT_MEASURED)" if receipt.sim_only_passed else "FAIL")
        )
        print(
            f"Generated Graft Connect Kit ({client_meta['label']} -> {robot_meta['label']} / {env_meta['label']})"
        )
        print(f"  Workspace     : {root}  (Trust: L0_OBSERVE · 0% motion)")
        print(f"  Mode          : {'ITAR / Air-Gapped LAN (zero cloud/vault)' if airgapped else ('Cloudflare Fleet Vault opt-in' if vault_enabled else '100% Offline Local Core')}")
        print(f"  Connect script: {script_path} (executable)")
        print(f"  Client config : {config_path}")
        print(f"  ROBOT.md      : {manifest_path} (signed · gate={gate_state})")
        if ros2_files:
            print(f"  ROS 2 bundle  : {root / 'ros2'}")
        print(f"  First prompt  : {prompt_path}")
        print(f"  Safety        : {SAFETY_BOUNDARY_STATEMENT}")
    return 0 if receipt.sim_only_passed else 1


def _fetch_local_json(url: str, *, timeout_s: float = 2.5) -> tuple[dict[str, Any] | None, str | None]:
    """Fetch JSON from a local robot-gate console endpoint without crashing when offline."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            if not isinstance(data, dict):
                return None, f"unexpected JSON payload type from {url}"
            return data, None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code} from {url}"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return None, f"server unreachable at {url} ({exc})"
    except json.JSONDecodeError as exc:
        return None, f"malformed JSON from {url}: {exc}"


def _cmd_interop_status(args: argparse.Namespace) -> int:
    """Inspect live `:8785/v1/interop/status` or emit an offline local interop summary."""
    root = Path(args.dir).resolve()
    base_url = str(args.url or f"http://127.0.0.1:{DEFAULT_CONSOLE_PORT}").rstrip("/")
    endpoint = f"{base_url}/v1/interop/status"

    live_data, err = _fetch_local_json(endpoint)
    if live_data is not None:
        payload: dict[str, Any] = dict(live_data)
        payload["online"] = True
        payload["source"] = "live_server"
        payload["url"] = endpoint
        payload["workspace"] = str(root)
        payload.setdefault("iso_13850_safety_boundary", ISO_13850_INTEROP_SAFETY_BOUNDARY)
    else:
        follower_id = "local_cell"
        audit_path = root / ".robot-gate" / "audit_log.jsonl"
        gate_yaml = root / "gate.yaml"
        if gate_yaml.is_file():
            try:
                cfg = GateConfig.load(gate_yaml)
                follower_id = cfg.embodiment
                audit_path = root / cfg.audit_path
            except Exception:
                pass
        recent_receipts: list[dict[str, Any]] = []
        if audit_path.is_file():
            try:
                for line in audit_path.read_text(encoding="utf-8").splitlines()[-100:]:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    if rec.get("event") == "delegation.evaluated":
                        det = rec.get("details") or {}
                        recent_receipts.append(
                            {
                                "receipt_id": det.get("receipt_id", ""),
                                "parent_robot_id": det.get("parent_robot_id", ""),
                                "follower_id": det.get("follower_id", follower_id),
                                "action": det.get("action", ""),
                                "decision": rec.get("decision", ""),
                                "reason_code": det.get("reason_code", ""),
                                "evaluated_at_utc": rec.get("ts", ""),
                            }
                        )
            except Exception:
                recent_receipts = []

        lease_snap = ZoneLeaseManager().snapshot()
        offline_peers_map, offline_peer_errors = load_trusted_peers_file(
            root / ".robot-gate" / TRUSTED_PEERS_FILENAME,
            base_dir=root,
        )
        offline_peers_list = [p.to_dict() for p in offline_peers_map.values()]
        offline_active = sum(1 for p in offline_peers_map.values() if not p.revoked)
        offline_revoked = sum(1 for p in offline_peers_map.values() if p.revoked)
        payload = {
            "ok": True,
            "online": False,
            "source": "offline_local",
            "url": endpoint,
            "offline_reason": err,
            "workspace": str(root),
            "follower_id": follower_id,
            "follower_key_id": "offline",
            "trusted_peers_count": len(offline_peers_list),
            "active_peers_count": offline_active,
            "revoked_peers_count": offline_revoked,
            "trusted_peers": offline_peers_list,
            "trusted_peer_load_errors": offline_peer_errors,
            "demoted_leaders": {},
            "recent_receipts": recent_receipts[-20:],
            "zone_leases": lease_snap,
            "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
        }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    mode_tag = _c("LIVE", "32;1") if payload.get("online") else _c("OFFLINE (LOCAL SUMMARY)", "33;1")
    print(f"robot-gate interop status [{mode_tag}]")
    print(f"  Follower      : {payload.get('follower_id', 'local_cell')} (key={payload.get('follower_key_id', 'n/a')})")
    if payload.get("online"):
        print(f"  Endpoint      : {endpoint}")
    else:
        print(f"  Workspace     : {root} (server stopped / unreachable at {base_url})")

    peers = payload.get("trusted_peers") or []
    print(
        f"  Trusted Peers : {payload.get('trusted_peers_count', len(peers))} total "
        f"({payload.get('active_peers_count', 0)} active, {payload.get('revoked_peers_count', 0)} revoked)"
    )
    for peer in peers:
        p_state = "REVOKED" if peer.get("revoked") else "ACTIVE"
        acts = ", ".join(peer.get("allowed_actions") or []) or "(none)"
        print(f"    - {peer.get('peer_id')} [{p_state}] key={peer.get('key_id')} actions={acts}")

    demoted = payload.get("demoted_leaders") or {}
    if demoted:
        print("  Demoted Leaders: " + ", ".join(f"{k} ({v})" for k, v in sorted(demoted.items())))

    zl = payload.get("zone_leases") or {}
    zones = zl.get("zones") or {}
    print(
        f"  Zone Leases   : {zl.get('active_lease_count', 0)} active / "
        f"{zl.get('declared_zone_count', len(zones))} declared "
        f"(default={zl.get('fail_closed_default', 'KEEP_OUT')}, clock={zl.get('clock', 'monotonic')})"
    )
    if zones:
        for zid, zinfo in sorted(zones.items()):
            if zinfo.get("status") == "HELD":
                print(
                    f"    - {zid}: HELD by {zinfo.get('holder_robot_id')} "
                    f"({zinfo.get('remaining_ms', 0)}ms / {zinfo.get('ttl_ms', 0)}ms remaining)"
                )
            else:
                rev = zinfo.get("last_revocation_reason")
                suffix = f" (last={rev})" if rev else ""
                print(f"    - {zid}: KEEP-OUT (FAIL-CLOSED){suffix}")
    else:
        print("    - (no shared zones declared; all shared zones default to KEEP-OUT (FAIL-CLOSED))")

    receipts = payload.get("recent_receipts") or []
    print(f"  Causal Receipts: {len(receipts)} recent")
    for rec in receipts[-8:]:
        print(
            f"    - {rec.get('parent_robot_id', '?')} -> {rec.get('decision', '?')} · "
            f"{rec.get('reason_code', '?')} · action={rec.get('action', '?')}"
        )

    print(f"  Safety Boundary (ISO 10218-2 / ISO 13850 · 0 PL/SIL): {payload['iso_13850_safety_boundary']}")
    return 0


def _cmd_interop_add_peer(args: argparse.Namespace) -> int:
    """Register or update a validated peer (ML-DSA-65 + Ed25519 key) in `.robot-gate/trusted_peers.json`."""
    root = Path(args.dir).resolve()
    peers_file = root / ".robot-gate" / TRUSTED_PEERS_FILENAME

    def _fail(msg: str) -> int:
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": msg,
                        "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
                    },
                    indent=2,
                )
            )
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    pubkey_pem: str | None = None
    if args.pubkey_file and args.pubkey_pem:
        return _fail("pass either --pubkey-file or --pubkey-pem, not both")
    if args.pubkey_file:
        pub_path = Path(args.pubkey_file).expanduser()
        if not pub_path.is_file():
            return _fail(f"public key file not found: {pub_path}")
        try:
            pubkey_pem = pub_path.read_text(encoding="utf-8")
        except OSError as exc:
            return _fail(f"failed to read public key file {pub_path}: {exc}")
    elif args.pubkey_pem:
        pubkey_pem = str(args.pubkey_pem)
    else:
        return _fail("one of --pubkey-file or --pubkey-pem is required")

    scopes: list[str] | None = None
    if args.scopes:
        parsed_scopes: list[str] = []
        for item in args.scopes:
            for part in str(item).split(","):
                cleaned = part.strip()
                if cleaned:
                    parsed_scopes.append(cleaned)
        scopes = parsed_scopes

    raw_entry: dict[str, Any] = {
        "peer_id": args.peer_id,
        "key_id": args.key_id or "",
        "role": args.role,
        "public_key_pem": pubkey_pem,
        "max_trust_level": args.max_trust_level,
        "revoked": bool(args.revoked),
    }
    if scopes is not None:
        raw_entry["allowed_actions"] = scopes

    try:
        peer = parse_trusted_peer(
            raw_entry,
            default_actions=DEFAULT_TRUSTED_PEER_ACTIONS,
            base_dir=root,
        )
        saved_path, all_peers = upsert_trusted_peer_file(peers_file, peer, base_dir=root)
    except Exception as exc:
        return _fail(str(exc))

    payload = {
        "ok": True,
        "peer": peer.to_dict(),
        "trusted_peers_path": str(saved_path),
        "trusted_peers_count": len(all_peers),
        "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Registered trusted peer '{peer.peer_id}' (role={peer.role}) -> {saved_path}")
        print(f"  Key ID  : {peer.key_id or '(any matching key_id)'}")
        print(f"  Scopes  : {', '.join(peer.allowed_actions) or '(none)'}")
        print(f"  Peers   : {len(all_peers)} total in {saved_path.name}")
    return 0


def _cmd_interop_verify_chain(args: argparse.Namespace) -> int:
    """Run offline dual-signed cross-robot `verify_causal_chain()` (exit 0 valid / 1 invalid)."""
    def _fail(msg: str) -> int:
        out = {
            "valid": False,
            "proposals_checked": 0,
            "receipts_checked": 0,
            "verified_links": [],
            "errors": [msg],
            "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
        }
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(f"INVALID/TAMPERED: {msg}", file=sys.stderr)
        return 1

    try:
        raw_proposals = json.loads(Path(args.proposals).read_text(encoding="utf-8"))
        raw_receipts = json.loads(Path(args.receipts).read_text(encoding="utf-8"))
        raw_keys = json.loads(Path(args.keys).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return _fail(f"failed to load causal chain input files: {exc}")

    if isinstance(raw_proposals, dict):
        if isinstance(raw_proposals.get("proposals"), list):
            proposals = raw_proposals["proposals"]
        elif "proposal_id" in raw_proposals:
            proposals = [raw_proposals]
        else:
            return _fail("proposals JSON must be a list of IntentProposal objects (or {'proposals': [...]})")
    elif isinstance(raw_proposals, list):
        proposals = raw_proposals
    else:
        return _fail("proposals JSON must be a list of IntentProposal objects")

    if isinstance(raw_receipts, dict):
        if isinstance(raw_receipts.get("receipts"), list):
            receipts = raw_receipts["receipts"]
        elif isinstance(raw_receipts.get("recent_receipts"), list):
            receipts = raw_receipts["recent_receipts"]
        elif "receipt_id" in raw_receipts:
            receipts = [raw_receipts]
        else:
            return _fail("receipts JSON must be a list of CausalReceipt objects (or {'receipts': [...]})")
    elif isinstance(raw_receipts, list):
        receipts = raw_receipts
    else:
        return _fail("receipts JSON must be a list of CausalReceipt objects")

    if isinstance(raw_keys, dict):
        if isinstance(raw_keys.get("peer_public_keys"), dict):
            keys_raw = raw_keys["peer_public_keys"]
        elif isinstance(raw_keys.get("keys"), dict):
            keys_raw = raw_keys["keys"]
        else:
            keys_raw = raw_keys
        keys = {str(k): (v if isinstance(v, str) else json.dumps(v)) for k, v in keys_raw.items()}
    else:
        return _fail("keys JSON must be a JSON object mapping robot_id (or robot_id:key_id) -> public key (pqc-hybrid-v1 key file JSON or Ed25519 PEM)")

    res = verify_causal_chain(proposals, receipts, keys, require_pq=bool(getattr(args, "require_pq", False)))

    if args.json:
        print(json.dumps(res, indent=2))
    elif res["valid"]:
        print(
            f"VALID: {len(res['verified_links'])} causal link(s) verified "
            f"({res['proposals_checked']} proposal(s), {res['receipts_checked']} receipt(s))"
        )
        for link in res["verified_links"]:
            print(
                f"  - {link.get('parent_robot_id')} -> {link.get('follower_id')} "
                f"[{link.get('decision')} · {link.get('reason_code')}] "
                f"action={link.get('action')} parent_sha256={str(link.get('parent_proposal_sha256', ''))[:16]}"
            )
        print(f"  Safety Boundary (ISO 10218-2 / ISO 13850 · 0 PL/SIL): {res['iso_13850_safety_boundary']}")
    else:
        print(
            f"INVALID/TAMPERED: {len(res['errors'])} error(s) "
            f"({res['proposals_checked']} proposal(s), {res['receipts_checked']} receipt(s))",
            file=sys.stderr,
        )
        for err in res["errors"]:
            print(f"  - {err}", file=sys.stderr)

    return 0 if res["valid"] else 1


def _cmd_sensors_status(args: argparse.Namespace) -> int:
    """Inspect live `:8785/v1/sensors/fabric` or emit an offline local SensorFabric summary."""
    root = Path(args.dir).resolve()
    base_url = str(args.url or f"http://127.0.0.1:{DEFAULT_CONSOLE_PORT}").rstrip("/")
    max_bytes = max(256, int(getattr(args, "max_bytes", 4096) or 4096))
    endpoint = f"{base_url}/v1/sensors/fabric?max_bytes={max_bytes}"

    live_data, err = _fetch_local_json(endpoint)
    if live_data is not None:
        payload: dict[str, Any] = dict(live_data)
        ai_ctx = payload.get("ai_context") or {}
        ai_bytes = len(json.dumps(ai_ctx, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        payload["online"] = True
        payload["source"] = "live_server"
        payload["url"] = endpoint
        payload["ai_context_bytes"] = ai_bytes
        payload["max_bytes"] = max_bytes
        payload.setdefault("iso_13850_safety_boundary", SENSOR_FABRIC_ISO_13850_BOUNDARY)
    else:
        fabric = SensorFabric()
        manifest_path = root / "ROBOT.md"
        if manifest_path.is_file():
            try:
                raw_doc = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
                if isinstance(raw_doc, dict) and isinstance(raw_doc.get("sensors"), list):
                    for s_item in raw_doc["sensors"]:
                        if isinstance(s_item, dict) and "sensor_id" in s_item and "modality" in s_item:
                            try:
                                fabric.register_sensor(s_item)
                            except Exception:
                                pass
            except Exception:
                pass
        hard_gates = fabric.evaluate_hard_gates()
        ai_ctx = fabric.to_ai_context(max_bytes=max_bytes)
        ai_bytes = SensorFabric._encoded_len(ai_ctx)
        sensors = [s.to_dict() for s in fabric.list_sensors()]
        payload = {
            "ok": bool(hard_gates["passed"]),
            "online": False,
            "source": "offline_local",
            "url": endpoint,
            "offline_reason": err,
            "workspace": str(root),
            "registered_sensors_count": len(sensors),
            "sensors": sensors,
            "manifest_sha256": hard_gates["manifest_sha256"],
            "hard_gates": hard_gates,
            "ai_context": ai_ctx,
            "ai_context_bytes": ai_bytes,
            "max_bytes": max_bytes,
            "iso_13850_safety_boundary": SENSOR_FABRIC_ISO_13850_BOUNDARY,
        }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    hg = payload.get("hard_gates") or {}
    gate_passed = bool(hg.get("passed", payload.get("ok", False)))
    gate_label = _c("ALLOW", "32;1") if gate_passed else _c("DENY", "31;1")
    mode_tag = _c("LIVE", "32;1") if payload.get("online") else _c("OFFLINE (LOCAL SUMMARY)", "33;1")

    print(f"robot-gate sensors status [{mode_tag}]  Hard Gate: {gate_label}")
    if payload.get("online"):
        print(f"  Endpoint        : {endpoint}")
    else:
        print(f"  Workspace       : {root} (server stopped / unreachable at {base_url})")
    print(f"  manifest_sha256 : {payload.get('manifest_sha256', '')} (EU 2023/1230 Art. 3(16))")
    print(
        f"  AI Context Size : {payload.get('ai_context_bytes', 0)} B / {max_bytes} B "
        f"(graft://sensors/context · <= {max_bytes} B)"
    )

    sensors = payload.get("sensors") or []
    ctx_sensors = (payload.get("ai_context") or {}).get("sensors") or {}
    hard_count = sum(1 for s in sensors if s.get("criticality") == "hard_gate")
    adv_count = sum(1 for s in sensors if s.get("criticality") == "advisory")
    print(f"  Sensors         : {len(sensors)} registered ({hard_count} hard_gate, {adv_count} advisory)")
    if sensors:
        for s in sensors:
            sid = str(s.get("sensor_id", ""))
            cs = ctx_sensors.get(sid) or {}
            fresh_str = "STALE" if cs.get("stale", True) else "FRESH"
            print(
                f"    - {sid}: modality={s.get('modality')} criticality={s.get('criticality')} "
                f"ttl={s.get('freshness_ttl_ms')}ms frame={s.get('frame_id', 'base_link')} [{fresh_str}]"
            )
    else:
        print("    - (none registered; use `robot-gate sensors propose --id <id> --modality <modality>`)")

    violations = hg.get("violations") or []
    if violations:
        print(f"  Hard-Gate Denies: {len(violations)} ({', '.join(hg.get('reason_codes') or [])})")
        for v in violations:
            print(f"    - [{v.get('code')}] {v.get('sensor_id')}: {v.get('message')}")
    keepouts = hg.get("dynamic_keepouts") or []
    if keepouts:
        print(f"  Dynamic Keepouts: {len(keepouts)} active AABB(s)")
    warnings = hg.get("warnings") or []
    if warnings:
        print(f"  Advisory Warnings: {len(warnings)}")

    boundary = payload.get("iso_13850_safety_boundary")
    boundary_stmt = boundary.get("statement") if isinstance(boundary, dict) else str(boundary)
    print(f"  Safety Boundary (0 PL/SIL): {boundary_stmt}")
    return 0


def _cmd_sensors_propose(args: argparse.Namespace) -> int:
    """Emit a ready-to-sign `ROBOT.md` `sensors:` YAML stanza with Art. 3(16) re-sign reminder."""
    criticality = args.criticality
    if not criticality:
        criticality = "advisory" if args.modality == "vision_audio" else "hard_gate"
    try:
        spec = SensorSpec(
            sensor_id=args.id,
            modality=args.modality,
            frame_id=args.frame,
            freshness_ttl_ms=int(args.ttl_ms),
            criticality=criticality,
            calibration_sha256=str(args.calibration_sha256 or ""),
            transport=str(args.transport or "ros2_topic"),
        )
    except (ValueError, TypeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    stanza = propose_robot_md_stanza(spec)
    reminder = (
        "EU 2023/1230 Art. 3(16) Reminder: Adding, swapping, or recalibrating a sensor may "
        "constitute a substantial modification. Review this stanza and re-sign ROBOT.md with "
        "your signing key (then run `robot-gate check --dir . --sim-only`) before arming actuators."
    )

    if args.json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "sensor": spec.to_dict(),
                    "stanza": stanza,
                    "art_3_16_resign_reminder": reminder,
                    "iso_13850_safety_boundary": SENSOR_FABRIC_ISO_13850_BOUNDARY,
                },
                indent=2,
            )
        )
        return 0

    print(stanza, end="")
    print(f"# Safety Boundary (0 PL/SIL): {SENSOR_FABRIC_ISO_13850_BOUNDARY['statement']}")
    return 0


def _cmd_registry_list(args: argparse.Namespace) -> int:
    """List offline Physical-AI hazard advisories (bundled baseline + optional local overlay)."""
    root = Path(args.dir).resolve()
    try:
        reg = HazardRegistry.load(root)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: failed to load hazard registry: {exc}", file=sys.stderr)
        return 2

    payload = reg.to_manifest_dict(embodiment=args.embodiment)
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    print(
        f"robot-gate registry list  (offline · 0 network calls · "
        f"{payload['count']}/{payload['total_registry_count']} advisories)"
    )
    print(f"  manifest_sha256 : {payload['registry_manifest_sha256']}")
    if payload["overlay_loaded"]:
        print(f"  overlay         : {payload['overlay_path']}")
    if payload["embodiment_filter"]:
        print(f"  embodiment      : {payload['embodiment_filter']}")
    for adv in payload["advisories"]:
        sev = str(adv["severity"]).upper()
        sev_col = "31;1" if sev == "CRITICAL" else ("33;1" if sev == "HIGH" else "36")
        embs = ",".join(adv["embodiments"])
        print(
            f"  [{_c(f'{sev:8s}', sev_col)}] {adv['advisory_id']}  "
            f"deny={adv['deny_code']}  emb={embs}  sha256={adv['canonical_sha256'][:12]}"
        )
        print(f"             {adv['title']}")
    print(f"  Safety Boundary : {ISO_13850_HAZARD_BOUNDARY}")
    return 0


def _cmd_registry_check(args: argparse.Namespace) -> int:
    """Audit a local robot-gate workspace against the offline Hazard Registry."""
    root = Path(args.dir).resolve()
    try:
        result = audit_cell_against_registry(root, embodiment=getattr(args, "embodiment", None))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: hazard registry check failed: {exc}", file=sys.stderr)
        return 2

    failed_ci = bool(args.fail_on_critical and result.critical_exposed_count > 0)
    payload = result.to_dict()
    payload["fail_on_critical"] = bool(args.fail_on_critical)
    payload["ci_passed"] = not failed_ci

    if args.json:
        print(json.dumps(payload, indent=2))
        return 1 if failed_ci else 0

    status_tag = _c("EXPOSED (CRITICAL)", "31;1") if result.critical_exposed_count > 0 else (
        _c("PARTIAL", "33;1") if result.exposed_count > 0 else _c("HARDENED", "32;1")
    )
    print(f"robot-gate registry check: {status_tag}  (embodiment={result.embodiment}, coverage={result.coverage_pct:.1f}%)")
    print(f"  Workspace       : {result.workspace_dir}")
    print(
        f"  Summary         : {result.covered_count} covered, {result.exposed_count} exposed "
        f"({result.critical_exposed_count} critical), {result.advisory_only_count} advisory-only "
        f"of {result.applicable_count} applicable"
    )
    print(f"  manifest_sha256 : {result.registry_manifest_sha256}")
    for f in result.findings:
        if f.status == "COVERED":
            mark = _c("COVERED      ", "32;1")
        elif f.status == "ADVISORY_ONLY":
            mark = _c("ADVISORY_ONLY", "36")
        else:
            mark = _c("EXPOSED      ", "31;1")
        print(f"  [{mark}] {f.advisory_id} ({f.severity.upper():8s}) {f.deny_code} - {f.reason}")
        if f.status != "COVERED":
            print(f"                  remediation: {f.remediation_action}")
    print(f"  Safety Boundary : {result.iso_13850_boundary}")
    return 1 if failed_ci else 0


def _find_workspace_public_key(root: Path) -> Path | None:
    """Locate a workspace's public key (never private keys)."""
    candidates: list[Path] = []
    gate_yaml = root / "gate.yaml"
    if gate_yaml.is_file():
        try:
            cfg = GateConfig.load(gate_yaml)
            if cfg.public_key_path:
                candidates.append(root / cfg.public_key_path)
        except Exception:
            pass
    candidates.extend(
        [
            root / ".robot-gate" / "keys" / "robot_gate.pub.json",
            root / ".robot-gate" / "keys" / "robot_gate.pub.pem",
            root / ".robot-gate" / "keys" / "ed25519_public.pem",
            root / "keys" / "ed25519_public.pem",
        ]
    )
    for cand in candidates:
        if cand.is_file():
            try:
                if "PRIVATE KEY" not in cand.read_text(encoding="utf-8", errors="ignore").upper():
                    return cand.resolve()
            except OSError:
                continue
    return None


def _resolve_lineage_file(args: argparse.Namespace, fallback_near: Path | None = None) -> Path | None:
    """Resolve explicit `--lineage-file`, `<dir>/.robot-gate/passport_lineage.json`, or nearest ancestor."""
    explicit = getattr(args, "lineage_file", None)
    if explicit:
        return Path(explicit).resolve()
    base_dir = Path(getattr(args, "dir", ".") or ".").resolve()
    cand = base_dir / PASSPORT_LINEAGE_REL_PATH
    if cand.is_file():
        return cand
    if fallback_near is not None:
        cur = fallback_near.resolve()
        if cur.is_file():
            cur = cur.parent
        for _ in range(4):
            probe = cur / PASSPORT_LINEAGE_REL_PATH
            if probe.is_file():
                return probe
            if cur.parent == cur:
                break
            cur = cur.parent
    return cand


def _resolve_lineage_chain_for_passport(
    passport: dict[str, Any],
    lineage_path: Path | None,
) -> list[dict[str, Any]]:
    """Return ascending-sequence ancestor chain ending with `passport`."""
    cur_sha = str(passport.get("passport_sha256") or "")
    lineage_blk = passport.get("lineage") if isinstance(passport.get("lineage"), dict) else {}
    cur_seq = int(lineage_blk.get("sequence_number") or 1)
    if cur_seq <= 1 or lineage_path is None or not lineage_path.is_file():
        return [passport]

    all_passports = load_passport_lineage(lineage_path)
    by_sha: dict[str, dict[str, Any]] = {}
    for p in all_passports:
        sha = str(p.get("passport_sha256") or "")
        if sha:
            by_sha[sha] = p
    if cur_sha:
        by_sha[cur_sha] = passport

    # Walk backward via supersedes_passport_sha256 links
    chain_rev: list[dict[str, Any]] = [passport]
    visited: set[str] = {cur_sha} if cur_sha else set()
    node = passport
    while True:
        lb = node.get("lineage") if isinstance(node.get("lineage"), dict) else {}
        sup = lb.get("supersedes_passport_sha256")
        if not sup or not isinstance(sup, str) or sup in visited:
            break
        parent = by_sha.get(sup)
        if parent is None:
            break
        visited.add(sup)
        chain_rev.append(parent)
        node = parent

    chain = list(reversed(chain_rev))
    # Fallback: if supersedes walk stopped early, include any same-chain_root entries with smaller sequence_number
    root_sha = lineage_blk.get("chain_root_sha256")
    if len(chain) < cur_seq and isinstance(root_sha, str) and root_sha:
        existing_shas = {str(p.get("passport_sha256") or "") for p in chain}
        extras: list[dict[str, Any]] = []
        for p in all_passports:
            p_sha = str(p.get("passport_sha256") or "")
            p_lin = p.get("lineage") if isinstance(p.get("lineage"), dict) else {}
            p_seq = int(p_lin.get("sequence_number") or 0)
            p_root = p_lin.get("chain_root_sha256") or p_sha
            if p_sha and p_sha not in existing_shas and p_root == root_sha and 1 <= p_seq < cur_seq:
                extras.append(p)
        if extras:
            chain = sorted(
                [*extras, *chain],
                key=lambda p: int((p.get("lineage") or {}).get("sequence_number") or 0),
            )
    return chain


def _cmd_passport_verify_chain(args: argparse.Namespace) -> int:
    """Offline fail-closed verification of a 10-year Annex IV passport lineage chain."""
    lineage_path = _resolve_lineage_file(args)
    if lineage_path is None or not lineage_path.is_file():
        msg = f"passport lineage file not found: {lineage_path}"
        if args.json:
            print(json.dumps({"valid": False, "errors": [msg], "safety_boundary": SAFETY_BOUNDARY_STATEMENT}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    try:
        raw = json.loads(lineage_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        msg = f"cannot read passport lineage {lineage_path}: {exc}"
        if args.json:
            print(json.dumps({"valid": False, "errors": [msg], "safety_boundary": SAFETY_BOUNDARY_STATEMENT}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    if isinstance(raw, dict) and isinstance(raw.get("passports"), list):
        passports = [p for p in raw["passports"] if isinstance(p, dict)]
    elif isinstance(raw, list):
        passports = [p for p in raw if isinstance(p, dict)]
    else:
        msg = f"passport lineage {lineage_path} must be a JSON array or object with 'passports' list"
        if args.json:
            print(json.dumps({"valid": False, "errors": [msg], "safety_boundary": SAFETY_BOUNDARY_STATEMENT}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    key: Any = args.key
    key_source: str | None = None
    if key is None:
        ws_pub = _find_workspace_public_key(Path(args.dir).resolve())
        if ws_pub is not None:
            key = ws_pub
            key_source = str(ws_pub)
    if key is None and getattr(args, "check_log", False) and passports:
        # Resolve signer keys from the signer directory across all kids in the chain
        dir_ring: dict[str, dict[str, str]] = {}
        domains: set[str] = set()
        for p in passports:
            for sig in p.get("signature") or []:
                kid = sig.get("kid") if isinstance(sig, dict) else None
                if not kid or kid in dir_ring:
                    continue
                try:
                    st, body = lookup_signer(str(kid), api=args.signers_api)
                except (OSError, ValueError):
                    continue
                if st == 200:
                    pubs = [
                        e for e in (body.get("published_by") or [])
                        if e.get("still_published") and key_valid_at(e, p.get("issued_at_utc"))
                    ]
                    if pubs:
                        dir_ring[pubs[0]["kid"]] = pubs[0]["public_jwk"]
                        domains.update(e["domain"] for e in pubs if e.get("domain"))
        if dir_ring:
            key = dir_ring
            key_source = ", ".join(sorted(domains))

    if key is None:
        result: dict[str, Any] = {
            "valid": False,
            "length": len(passports),
            "chain_root_sha256": None,
            "head_passport_sha256": None,
            "head_sequence_number": None,
            "retention_years": None,
            "verified_passports": 0,
            "errors": [
                "no public verification key provided (pass --key or run inside a signed workspace)"
            ],
            "warnings": [],
        }
    else:
        result = verify_passport_lineage(
            passports, key, require_signatures=True, require_pq=bool(getattr(args, "require_pq", False))
        )

    log_checks: list[dict[str, Any]] = []
    if getattr(args, "check_log", False):
        for p in passports:
            sha = str(p.get("passport_sha256") or "")
            seq = (p.get("lineage") or {}).get("sequence_number") if isinstance(p.get("lineage"), dict) else None
            if not sha:
                log_checks.append({"sequence_number": seq, "passport_sha256": None, "found": False, "error": "missing passport_sha256"})
                continue
            try:
                st, body = lookup_passport_in_log(sha, api=args.api)
                if st == 200 and body.get("found"):
                    e = body.get("entry") or {}
                    log_checks.append({
                        "sequence_number": seq,
                        "passport_sha256": sha,
                        "found": True,
                        "log_index": e.get("log_index"),
                        "logged_at": e.get("logged_at"),
                        "replaced_by": body.get("replaced_by"),
                    })
                elif st == 200:
                    log_checks.append({"sequence_number": seq, "passport_sha256": sha, "found": False, "error": None})
                else:
                    err_msg = (body.get("errors") or [f"HTTP {st}"])[0]
                    log_checks.append({"sequence_number": seq, "passport_sha256": sha, "found": False, "error": str(err_msg)})
            except OSError as exc:
                log_checks.append({"sequence_number": seq, "passport_sha256": sha, "found": False, "error": str(exc)})
        result["log_checks"] = log_checks
        result["log_all_found"] = bool(log_checks) and all(c.get("found") for c in log_checks)

    result["lineage_file"] = str(lineage_path)
    result["key_source"] = key_source
    result["safety_boundary"] = SAFETY_BOUNDARY_STATEMENT

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        ok = bool(result.get("valid"))
        print(
            f"robot-gate passport verify-chain: {'PASS' if ok else 'FAIL'}  "
            f"({result.get('verified_passports', 0)}/{result.get('length', 0)} revisions verified)"
        )
        print(f"  lineage_file        : {lineage_path}")
        if key_source:
            print(f"  key_source          : {key_source}")
        print(f"  chain_root_sha256   : {result.get('chain_root_sha256')}")
        print(f"  head_passport_sha256: {result.get('head_passport_sha256')}")
        print(f"  head_sequence_number: {result.get('head_sequence_number')}")
        print(f"  retention_years     : {result.get('retention_years')}")
        for e in result.get("errors") or []:
            print(f"  error: {e}")
        for w in result.get("warnings") or []:
            print(f"  note: {w}")
        if log_checks:
            for c in log_checks:
                if c.get("found"):
                    print(f"  public log rev #{c.get('sequence_number')}: entry {c.get('log_index')} ({c.get('logged_at')})")
                elif c.get("error"):
                    print(f"  public log rev #{c.get('sequence_number')}: lookup failed ({c.get('error')})")
                else:
                    print(f"  public log rev #{c.get('sequence_number')}: not logged")
        print(f"  Safety Boundary     : {SAFETY_BOUNDARY_STATEMENT}")
    return 0 if result.get("valid") else 1


def _cmd_passport_verify(args: argparse.Namespace) -> int:
    """Check one GRAFT_CELL_PASSPORT.json offline: hash, boundary, lineage fields and signature."""
    path = Path(args.passport)
    try:
        passport = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read passport {path}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(passport, dict):
        print("error: passport must be a JSON object", file=sys.stderr)
        return 2
    key = args.key
    key_source = None
    if key is None and getattr(args, "check_log", False):
        kids = [s.get("kid") for s in passport.get("signature") or [] if isinstance(s, dict) and s.get("kid")]
        for kid in kids:
            try:
                st, body = lookup_signer(str(kid), api=args.signers_api)
            except (OSError, ValueError):
                continue
            issued = passport.get("issued_at_utc")
            pubs = [p for p in (body.get("published_by") or []) if p.get("still_published") and key_valid_at(p, issued)] if st == 200 else []
            if pubs:
                key = {p["kid"]: p["public_jwk"] for p in pubs[:1]}
                key_source = ", ".join(sorted({p["domain"] for p in pubs}))
                break
    try:
        result = verify_cell_passport(
            passport, key, require_signature=key is not None, require_pq=bool(getattr(args, "require_pq", False))
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if key is None and result.get("valid"):
        result = {**result, "valid": False}
        result.setdefault("warnings", []).append(
            "signature not checked: pass --key with the signer's public key (PEM, JWK or keyring JSON)"
        )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        ok = bool(result.get("valid"))
        print(f"robot-gate passport verify: {'PASS' if ok else 'FAIL'}  ({path.name})")
        print(f"  passport_id     : {result.get('passport_id')}")
        print(f"  passport_sha256 : {result.get('passport_sha256')}")
        print(f"  sequence_number : {result.get('sequence_number')}")
        print(f"  signed          : {result.get('signed')}   signature_verified: {result.get('signature_verified')}")
        if key_source:
            print(f"  key from        : {key_source} (its /.well-known/rcan-keys.json, via the signer directory)")
        xc = result.get("rust_cross_check")
        if xc == "agreed":
            print("  second check    : graft-verify (Rust) agrees on the hash and signature")
        elif xc == "disagreed":
            print("  second check    : graft-verify (Rust) DISAGREES; see the errors below")
        cell = passport.get("cell") or {}
        integ = passport.get("integrator") or {}
        print(f"  cell            : {cell.get('organization')} / {cell.get('embodiment')} ({cell.get('trust_level')})")
        if integ.get("partner_org"):
            print(f"  commissioned by : {integ.get('partner_org')} {integ.get('commissioning_date') or ''}".rstrip())
        for e in result.get("errors") or []:
            print(f"  error: {e}")
        for w in result.get("warnings") or []:
            print(f"  note: {w}")
        if getattr(args, "check_log", False) and passport.get("passport_sha256"):
            try:
                st, body = lookup_passport_in_log(str(passport["passport_sha256"]), api=args.api)
                if st == 200 and body.get("found"):
                    e = body["entry"]
                    print(f"  public log      : entry {e['log_index']}, first logged {e['logged_at']}")
                    if body.get("replaced_by"):
                        print(f"  note: a newer passport replaces this one (log entry {body['replaced_by']['log_index']})")
                elif st == 200:
                    print("  public log      : not logged")
                else:
                    print(f"  public log      : lookup failed ({(body.get('errors') or [st])[0]})")
            except OSError as exc:
                print(f"  public log      : could not reach the log ({exc})")
            sig_kids = [s.get("kid") for s in passport.get("signature") or [] if isinstance(s, dict) and s.get("kid")]
            for kid in sig_kids:
                try:
                    sst, sbody = lookup_signer(str(kid), api=args.signers_api)
                except (OSError, ValueError) as exc:
                    print(f"  signer key      : could not reach the signer directory ({exc})")
                    continue
                pubs = (sbody.get("published_by") or []) if sst == 200 else []
                if pubs:
                    for p in pubs:
                        state = "publishes it" if p.get("still_published") else "no longer publishes it"
                        when = "valid when this passport was signed" if key_valid_at(p, passport.get("issued_at_utc")) else "NOT valid when this passport was signed"
                        print(f"  signer key      : {p['domain']} {state} (says it is {p.get('organization_claimed') or 'unnamed'}); {when}")
                        if p.get("revoked_at"):
                            print(f"  note: {p['domain']} revoked this key at {p['revoked_at']}")
                else:
                    print("  signer key      : no website in the signer directory publishes this key")
        print("  A pass means the file is unchanged and signed by this key. It does not mean the cell is safe;")
        print("  the software is not an emergency stop and carries no PL or SIL rating.")
    return 0 if result.get("valid") else 1


def _integrator_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    org = (getattr(args, "integrator", None) or "").strip()
    if not org:
        if any(getattr(args, k, None) for k in ("engineer", "commissioned", "partner_id")):
            raise SystemExit("error: --engineer, --commissioned and --partner-id need --integrator")
        return None
    date = (getattr(args, "commissioned", None) or time.strftime("%Y-%m-%d")).strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise SystemExit("error: --commissioned must be YYYY-MM-DD")
    return {
        "partner_org": org,
        "partner_id": (getattr(args, "partner_id", None) or None),
        "commissioning_engineer": (getattr(args, "engineer", None) or None),
        "commissioning_date": date,
    }


def _cmd_passport_handover(args: argparse.Namespace) -> int:
    """Build the folder an integrator gives the end customer: pack, passport, public key, log entry, note."""
    import shutil
    import zipfile

    pack = Path(args.pack)
    key = Path(args.key)
    if not pack.is_file() or not key.is_file():
        print(f"error: need an existing --pack zip and --key file ({pack}, {key})", file=sys.stderr)
        return 2
    key_text = key.read_text(encoding="utf-8", errors="ignore")
    try:
        key_json = json.loads(key_text) if key_text.lstrip().startswith("{") else None
    except ValueError:
        key_json = None
    from .pqsig import looks_like_private_key_json

    if "PRIVATE KEY" in key_text or (key_json is not None and looks_like_private_key_json(key_json)):
        print("error: --key is a private key. Give the PUBLIC key; never hand over a private key.", file=sys.stderr)
        return 2
    try:
        with zipfile.ZipFile(pack) as zf:
            passport = json.loads(zf.read(PASSPORT_FILENAME).decode("utf-8"))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        print(f"error: no readable {PASSPORT_FILENAME} in {pack}: {exc}", file=sys.stderr)
        return 2
    pv = verify_cell_passport(passport, key, require_signature=True)
    packv = verify_compliance_pack(pack)
    if not pv.get("valid") or not packv.valid:
        for e in (pv.get("errors") or []) + list(packv.errors):
            print(f"error: {e}", file=sys.stderr)
        print("error: the pack or passport does not verify with this key; nothing was built", file=sys.stderr)
        return 1
    if not (passport.get("integrator") or {}).get("partner_org"):
        print("note: this passport does not name an integrator. Rebuild the pack with --integrator to put your name on it.")

    entry = None
    public_url = None
    ancestors_logged = 0
    if args.log or args.publish or getattr(args, "with_lineage", False):
        try:
            if getattr(args, "with_lineage", False):
                lineage_path = _resolve_lineage_file(args, fallback_near=pack)
                chain = _resolve_lineage_chain_for_passport(passport, lineage_path)
                lin_res = submit_lineage_to_log(
                    chain,
                    key,
                    api=args.api,
                    publish_head=bool(args.publish),
                    passports_api=args.passports_api,
                )
                status = int(lin_res.get("status", 0))
                body = lin_res
                ancestors_logged = int(lin_res.get("ancestors_logged", 0))
            elif args.publish:
                status, body = publish_passport(passport, key, api=args.passports_api)
            else:
                status, body = submit_passport_to_log(passport, key, api=args.api)
        except (OSError, ValueError) as exc:
            print(f"error: could not log the passport: {exc}", file=sys.stderr)
            return 2
        if status not in (200, 201) or not body.get("ok"):
            for e in body.get("errors") or [f"HTTP {status}"]:
                print(f"error: public log refused it: {e}", file=sys.stderr)
            return 1
        entry = body["entry"]
        public_url = body.get("url")

    out = Path(args.out) if args.out else Path.cwd() / f"handover-{passport.get('passport_id', 'cell')}"
    if out.exists() and any(out.iterdir()):
        print(f"error: {out} exists and is not empty", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    key_name = "signer.pub.json" if key_json is not None else ("signer.pub.pem" if key.suffix.lower() == ".pem" else key.name)
    shutil.copy2(pack, out / pack.name)
    shutil.copy2(key, out / key_name)
    (out / PASSPORT_FILENAME).write_text(json.dumps(passport, indent=2) + "\n", encoding="utf-8")
    if entry:
        (out / "GRAFT_CELL_PASSPORT.log-entry.json").write_text(json.dumps(entry, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / VERIFY_OFFLINE_FILENAME).write_text(
        render_verify_offline_card(passport, zip_filename=pack.name, key_filename=key_name, log_entry=entry, public_url=public_url), encoding="utf-8"
    )
    zip_path = out.with_suffix(".zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(out.iterdir()):
            zf.write(f, arcname=f"{out.name}/{f.name}")
    kids = [s.get("kid") for s in passport.get("signature") or [] if isinstance(s, dict)]
    print(f"robot-gate passport handover: built {out} and {zip_path.name}")
    for f in sorted(out.iterdir()):
        print(f"  {f.name}")
    if entry:
        print(f"  public log: entry {entry['log_index']} ({entry['logged_at']})")
    if ancestors_logged > 0:
        print(f"  lineage   : anchored {ancestors_logged} prior revision(s) in ascending order before head")
    if public_url:
        print(f"  published : {public_url}  (send this link to your customer)")
    print(f"  Tell your customer the key id by another route (your website, or a separate email): {', '.join(kids)}")
    return 0


def _cmd_passport_signer_file(args: argparse.Namespace) -> int:
    """Write the RCAN key set to publish at https://<domain>/.well-known/rcan-keys.json."""
    try:
        doc = build_signer_file([Path(k) for k in args.private_key], domain=args.domain, organization=args.org, valid_days=args.valid_days)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(doc, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        dom = _normalize_signer_domain(args.domain)
        print(f"wrote {args.out} (an RCAN key set: public keys, validity times and proofs only)")
        print(f"Publish it at https://{dom}/.well-known/rcan-keys.json (merge the keys in if you already publish one), then run:")
        print(f"  uvx robot-gate passport register-domain {dom}")
        print(f"Keys expire after {args.valid_days} days (RCAN). Passports signed before then stay checkable; make a new key before expiry.")
    else:
        print(text, end="")
    return 0


def _cmd_passport_register_domain(args: argparse.Namespace) -> int:
    """Ask graftrobotics.ai to fetch and record the domain's rcan-keys.json."""
    try:
        status, body = register_signer_domain(args.domain, api=args.signers_api)
    except OSError as exc:
        print(f"error: could not reach the signer directory: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"status": status, **body}, indent=2, sort_keys=True))
    if status != 200 or not body.get("ok"):
        if not args.json:
            for e in body.get("errors") or [f"HTTP {status}"]:
                print(f"error: {e}", file=sys.stderr)
        return 1
    if not args.json:
        print(f"robot-gate passport register-domain: {body['domain']} is in the signer directory")
        for k in body.get("keys") or []:
            state = "published" if k.get("still_published") else "no longer published"
            print(f"  {k['kid']}  {state}, first seen {k['first_seen']}")
    return 0


def _cmd_passport_unpublish(args: argparse.Namespace) -> int:
    """Take a published passport down, signed with the passport's private key."""
    try:
        passport = json.loads(Path(args.passport).read_text(encoding="utf-8"))
        status, body = unpublish_passport(str(passport.get("passport_sha256", "")), args.private_key, api=args.passports_api)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if status != 200 or not body.get("ok"):
        for e in body.get("errors") or [f"HTTP {status}"]:
            print(f"error: {e}", file=sys.stderr)
        return 1
    print("robot-gate passport unpublish: the passport page now says it was unpublished. Its public log entry (hash only) stays.")
    return 0


def _cmd_passport_log(args: argparse.Namespace) -> int:
    """Add a signed passport's hash to the public log and save the entry next to the passport."""
    path = Path(args.passport)
    try:
        passport = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read passport {path}: {exc}", file=sys.stderr)
        return 2
    local = verify_cell_passport(passport, args.key, require_signature=True)
    if not local.get("valid"):
        for e in local.get("errors") or []:
            print(f"error: {e}", file=sys.stderr)
        print("error: passport does not verify locally; nothing was sent", file=sys.stderr)
        return 1
    ancestors_logged = 0
    try:
        if getattr(args, "with_lineage", False):
            lineage_path = _resolve_lineage_file(args, fallback_near=path)
            chain = _resolve_lineage_chain_for_passport(passport, lineage_path)
            lin_res = submit_lineage_to_log(
                chain,
                args.key,
                api=args.api,
                publish_head=bool(getattr(args, "publish", False)),
                passports_api=args.passports_api,
            )
            status = int(lin_res.get("status", 0))
            body = lin_res
            ancestors_logged = int(lin_res.get("ancestors_logged", 0))
        elif getattr(args, "publish", False):
            status, body = publish_passport(passport, args.key, api=args.passports_api)
        else:
            status, body = submit_passport_to_log(passport, args.key, api=args.api)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"status": status, **body}, indent=2, sort_keys=True))
    if status not in (200, 201) or not body.get("ok"):
        if not args.json:
            for e in body.get("errors") or [f"HTTP {status}"]:
                print(f"error: {e}", file=sys.stderr)
        return 1
    entry = body["entry"]
    out = Path(args.out) if args.out else path.with_name(path.stem + ".log-entry.json")
    out.write_text(json.dumps(entry, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not args.json:
        word = "already in" if body.get("already_logged") else "added to"
        print(f"robot-gate passport log: {word} the public log as entry {entry['log_index']} ({entry['logged_at']})")
        if ancestors_logged > 0:
            print(f"  lineage    : anchored {ancestors_logged} prior revision(s) in ascending order before head")
        print(f"  entry_hash : {entry['entry_hash']}")
        print(f"  saved      : {out}  (keep it; it is your copy of the log entry)")
        if body.get("url"):
            print(f"  published  : {body['url']}  (anyone with the link can see this passport)")
            print("  Sent: the passport and your public key. It is now public; `robot-gate passport unpublish` takes it down.")
        else:
            print("  Sent: the passport and your public key. Kept by the log: its hash, key id, revision links and time.")
    return 0


def _cmd_registry_sync(args: argparse.Namespace) -> int:
    """Opt-in sync of signed hazard advisories from a remote registry URL into local overlay."""
    import inspect

    from . import hazard_registry as _hr

    sync_fn = getattr(_hr, "sync_registry_from_url", None)
    if sync_fn is None:
        msg = "sync_registry_from_url is not available in robot_gate.hazard_registry"
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    root = Path(args.dir).resolve()
    out_path = Path(args.out).resolve() if getattr(args, "out", None) else (root / _hr.DEFAULT_OVERLAY_RELPATH)
    url = str(args.url).strip()

    sig = inspect.signature(sync_fn)
    kwargs: dict[str, Any] = {}
    if "url" in sig.parameters:
        kwargs["url"] = url
    if "out_path" in sig.parameters:
        kwargs["out_path"] = out_path
    elif "overlay_path" in sig.parameters:
        kwargs["overlay_path"] = out_path
    elif "workspace_dir" in sig.parameters:
        kwargs["workspace_dir"] = root
    if getattr(args, "key", None):
        if "public_key_pem" in sig.parameters:
            kwargs["public_key_pem"] = Path(args.key).resolve()
        elif "public_key" in sig.parameters:
            kwargs["public_key"] = Path(args.key).resolve()

    try:
        if not kwargs:
            res = sync_fn(url, out_path)
        else:
            res = sync_fn(**kwargs)
    except (OSError, ValueError, RuntimeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: registry sync failed: {exc}", file=sys.stderr)
        return 1

    payload = res.to_dict() if hasattr(res, "to_dict") else (dict(res) if isinstance(res, dict) else {"ok": True, "result": res})
    ok = bool(payload.get("ok", True))
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"robot-gate registry sync: {'OK' if ok else 'FAIL'}  ({url} -> {out_path})")
        if payload.get("count") is not None:
            print(f"  advisories      : {payload['count']}")
        if payload.get("registry_manifest_sha256"):
            print(f"  manifest_sha256 : {payload['registry_manifest_sha256']}")
        print(f"  Safety Boundary : {ISO_13850_HAZARD_BOUNDARY}")
    return 0 if ok else 1


def _cmd_registry_submit_anon(args: argparse.Namespace) -> int:
    """Opt-in submission of a scrubbed zero-PII hazard advisory draft (`graft.hazard_advisory_draft/0.1`)."""
    import inspect

    from . import hazard_registry as _hr

    submit_fn = getattr(_hr, "submit_anonymized_draft", None)
    if submit_fn is None:
        msg = "submit_anonymized_draft is not available in robot_gate.hazard_registry"
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    in_path = Path(args.input).resolve()
    try:
        draft = json.loads(in_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"unable to read --input {in_path}: {exc}"
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2
    if not isinstance(draft, dict):
        msg = f"--input {in_path} must contain a JSON object"
        if args.json:
            print(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 2

    url = str(args.url).strip()
    sig = inspect.signature(submit_fn)
    try:
        if "url" in sig.parameters:
            res = submit_fn(draft, url=url)
        else:
            res = submit_fn(draft, url)
    except (OSError, ValueError, RuntimeError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: registry submit-anon failed: {exc}", file=sys.stderr)
        return 1

    if isinstance(res, tuple) and len(res) == 2 and isinstance(res[0], int) and isinstance(res[1], dict):
        status, body = res
        payload = {"status": status, **body}
        ok = status in (200, 201) and bool(body.get("ok", True))
    else:
        payload = res.to_dict() if hasattr(res, "to_dict") else (dict(res) if isinstance(res, dict) else {"ok": True, "result": res})
        ok = bool(payload.get("ok", True))

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"robot-gate registry submit-anon: {'OK' if ok else 'FAIL'}  ({in_path.name} -> {url})")
        if payload.get("draft_id"):
            print(f"  draft_id        : {payload['draft_id']}")
        print(f"  Safety Boundary : {ISO_13850_HAZARD_BOUNDARY}")
    return 0 if ok else 1


def _cmd_registry_export_anon(args: argparse.Namespace) -> int:
    """Export a zero-IP / zero-PII anonymized advisory draft (`graft.hazard_advisory_draft/0.1`)."""
    raw_incident: dict[str, Any] = {}
    if args.input:
        in_path = Path(args.input).resolve()
        try:
            loaded = json.loads(in_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            if args.json:
                print(json.dumps({"ok": False, "error": f"unable to read --input {in_path}: {exc}"}, indent=2))
            else:
                print(f"error: unable to read --input {in_path}: {exc}", file=sys.stderr)
            return 2
        if not isinstance(loaded, dict):
            msg = f"--input {in_path} must contain a JSON object"
            if args.json:
                print(json.dumps({"ok": False, "error": msg}, indent=2))
            else:
                print(f"error: {msg}", file=sys.stderr)
            return 2
        raw_incident = loaded

    try:
        draft = anonymize_incident_to_advisory(
            raw_incident,
            deny_code=args.deny_code,
            embodiment=args.embodiment,
            modality=getattr(args, "modality", None),
            severity=getattr(args, "severity", None),
        )
    except ValueError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    out_path: Path | None = None
    if args.out:
        out_path = Path(args.out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(draft, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(draft, indent=2))
        return 0

    print(f"Exported anonymized hazard advisory draft: {draft['draft_id']} ({draft['schema']})")
    print(f"  Embodiment      : {draft['embodiment_family']}")
    print(f"  Deny Code       : {draft['deny_code']}  (severity={draft['severity']}, modality={draft['modality']})")
    print(f"  Failure Class   : {draft['failure_class']}")
    print(f"  PII Stripped    : {', '.join(draft['pii_fields_stripped']) or '(none)'}")
    print(f"  canonical_sha256: {draft['canonical_sha256']}")
    if out_path is not None:
        print(f"  Output File     : {out_path}")
    print(f"  Notice          : {draft['opt_in_notice']}")
    print(f"  Safety Boundary : {draft['iso_13850_boundary']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "Command Groups (Non-Breaking Subcommands):\n"
        "  Core Cell            : setup, status, go-live, phone, hold, stop-means, estop, upgrade, init, check, why, serve, demo, snapshot, onboard, install-hook, install-systemd\n"
        "  Change & Signing     : change, foreseen, sign, keys, bench, audit\n"
        "  Evidence & Compliance: handover, compliance-pack, passport, boundary, cra, evidence-export, spoc, registry, verify, verify-audit, verify-report, vault\n"
        "  Integrations         : connect, mcp, mcp-config, ros2-bridge, devices, interop, sensors, microduck, memory, model, stack\n"
        "  Labs                 : packs, set, plan\n"
        "\n"
        "Workflow Tracks (Offline by Default · 0 Phone-Home):\n"
        "  1. Quickstart & Local Cell Console\n"
        "       robot-gate setup --dir ~/cell                 Guided 6-stage cell setup (signed init, stop means, baseline, service)\n"
        "       robot-gate status --dir ~/cell                One-screen status: gate, service, signature, changes, phone, next step\n"
        "       robot-gate go-live --dir ~/cell               Bring-up checklist before a real move\n"
        "       robot-gate upgrade --dir ~/cell               Repeatable in-place upgrade (detects service, refuses while armed)\n"
        f"       robot-gate serve --dir . --port {DEFAULT_CONSOLE_PORT} --open   Launch local Graft Cell Console in browser\n"
        "\n"
        "  2. AI / MCP & ROS 2 Runtime Integration\n"
        "       robot-gate connect --client claude --robot ur5e --env industrial\n"
        "       robot-gate mcp --dir .                        Start stdio MCP gate server for AI clients\n"
        "       robot-gate ros2-bridge --dir . --mode shadow  ROS 2 / MoveIt 2 pre-flight boundary node\n"
        "\n"
        "  3. Audit, Compliance & Opt-In Fleet Vault (Passports & Hazard Registry)\n"
        "       robot-gate change --dir .                     Record what changed, re-run checks, sign change record\n"
        "       robot-gate check --dir . --sim-only           Run 4-stage deterministic pre-flight gate\n"
        "       robot-gate compliance-pack --dir .            Generate ISO 10218:2025 / EU 2023/1230 ZIP\n"
        "       robot-gate passport verify-chain --dir .      Offline-verify 10-year Annex IV passport chain\n"
        "       robot-gate registry check --dir .             Offline-audit cell against Hazard Registry\n"
        "       robot-gate vault status                       Opt-in Fleet Vault (0 network without key)\n"
        "\n"
        "Safety Boundary: Software pre-flight gate only; paired with hardwired ISO 13850 E-stops (0 PL/SIL credit)."
    )
    parser = argparse.ArgumentParser(
        prog="robot-gate",
        description=("Checks robot moves against the signed limits of a cell. What to do now: robot-gate status. "
                     "Send a HOLD now: robot-gate hold."),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--version", action="version", version=f"robot-gate {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def _add_doc_export_args(p: argparse.ArgumentParser, out_help: str, lang_help: str) -> None:
        p.add_argument("--dir", default=".", help="Workspace directory")
        p.add_argument("--out", default=None, help=out_help)
        p.add_argument("--lang", default="en", choices=list(SUPPORTED_PACK_LANGUAGES), help=lang_help)
        p.add_argument("--org", default=None, help="Organization legal name override")
        p.add_argument("--embodiment", default=None, help="Embodiment name override")
        p.add_argument("--json", action="store_true", help="Output structured JSON")

    def _add_microduck_conn_override_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--dir", default=".", help="Workspace directory containing .robot-gate/microduck_pairing.json")
        p.add_argument("--transport", choices=["tcp", "unix"], default=None, help="Override transport")
        p.add_argument("--host", default=None, help="Override host")
        p.add_argument("--port", type=int, default=None, help="Override TCP port")
        p.add_argument("--socket", default=None, help="Override Unix socket path")
        p.add_argument("--token", default=None, help="Override bridge token")
        p.add_argument("--token-file", default=None, help="Override bridge token file")
        p.add_argument("--timeout", type=float, default=2.0, help="RPC timeout seconds")
        p.add_argument("--json", action="store_true", help="Output structured JSON")

    def _add_passport_lineage_args(p: argparse.ArgumentParser, *, publish_help: str) -> None:
        p.add_argument("--dir", default=".", help="Workspace directory for .robot-gate/passport_lineage.json lookup (with --with-lineage)")
        p.add_argument("--lineage-file", default=None, help="Explicit path to passport_lineage.json (with --with-lineage)")
        p.add_argument(
            "--with-lineage",
            action="store_true",
            help="Walk .robot-gate/passport_lineage.json in ascending sequence order and log unlogged ancestors first (prevents HTTP 409)",
        )
        p.add_argument("--api", default=PASSPORT_LOG_API, help=argparse.SUPPRESS)
        p.add_argument("--publish", action="store_true", help=publish_help)
        p.add_argument("--passports-api", default=PASSPORTS_API, help=argparse.SUPPRESS)

    p_init = sub.add_parser("init", help="Initialize ROBOT.md, gate.yaml, keys, and baseline profile")
    p_init.add_argument("--dir", default=".", help="Target workspace directory")
    p_init.add_argument("--preset", choices=sorted(PRESET_EMBODIMENTS), default="so-arm101")
    p_init.add_argument("--org", default="Graft Robotics")
    p_init.add_argument("--kid", default="local-dev-1")
    p_init.add_argument(
        "--sign",
        dest="sign",
        action="store_const",
        const=True,
        default=None,
        help="Generate a signing key (ML-DSA-65 + Ed25519) and sign ROBOT.md (the default for a new cell; "
        "for an existing ROBOT.md only with this flag)",
    )
    p_init.add_argument(
        "--no-sign",
        dest="sign",
        action="store_const",
        const=False,
        help="Do not make a signing key or sign ROBOT.md (a cell for trying things out; it cannot pair a phone)",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing ROBOT.md")
    p_init.add_argument(
        "--with-gateway",
        action="store_true",
        default=False,
        help="Opt in to robot-md-gateway (:8080) integration in gate.yaml (default: OFF)",
    )
    p_init.add_argument(
        "--with-robot-md",
        action="store_true",
        default=False,
        help="Opt in to robot-md CLI integration in gate.yaml (default: OFF)",
    )
    p_init.add_argument(
        "--with-rcan",
        action="store_true",
        default=False,
        help="Opt in to RCAN key-set (rcan-keys.json) integration in gate.yaml (default: OFF)",
    )
    p_init.add_argument(
        "--rrf-url",
        default=None,
        help="Opt in to Robot Registry Foundation (RRF) key resolver URL (default: OFF, 0 outbound calls)",
    )
    p_init.add_argument(
        "--with-hal",
        action="store_true",
        default=False,
        help="Opt in to castor-hal hardware driver integration in gate.yaml (default: OFF)",
    )
    p_init.add_argument(
        "--with-cell-memory",
        action="store_true",
        default=False,
        help="Opt in to Tier-1 signed Cell Swap Memory (.graftmem.json) in gate.yaml (default: OFF)",
    )
    p_init.add_argument(
        "--with-local-vlm",
        action="store_true",
        default=False,
        help="Opt in to Tier-2 local loopback VLM critic (Ollama/vLLM/llama.cpp) in gate.yaml (default: OFF)",
    )
    p_init.add_argument(
        "--with-micro-head",
        action="store_true",
        default=False,
        help="Opt in to Tier-1 ONNX / portable grasp-contact micro-head in gate.yaml (default: OFF)",
    )
    p_init.set_defaults(func=_cmd_init)

    p_stack = sub.add_parser(
        "stack",
        help="Show active offline open-source core specs and strictly opt-in ecosystem layer statuses",
    )
    p_stack.add_argument("--dir", default=".", help="Workspace directory containing optional gate.yaml")
    p_stack.add_argument("--json", action="store_true", help="Output structured JSON")
    p_stack.set_defaults(func=_cmd_stack)

    p_verify = sub.add_parser(
        "verify",
        help="Offline-verify ROBOT.md, envelope.json (bounded-embodiment), and audit_log.jsonl",
    )
    p_verify.add_argument("--dir", default=".", help="Workspace directory to verify")
    p_verify.add_argument("--json", action="store_true", help="Output structured JSON")
    p_verify.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_verify.set_defaults(func=_cmd_verify)

    p_conn = sub.add_parser(
        "connect",
        help="Generate MCP/ROS 2 client integration kit (connect-graft.sh, AI client config, signed ROBOT.md, ROS 2 bundle, FIRST_PROMPT.md)",
    )
    p_conn.add_argument(
        "--client",
        choices=list(_CONNECT_CLIENTS.keys()),
        default="claude",
        help="Target AI brain / MCP client",
    )
    p_conn.add_argument(
        "--robot",
        choices=list(_CONNECT_ROBOTS.keys()),
        default="ur5e",
        help="Target robot embodiment",
    )
    p_conn.add_argument(
        "--env",
        choices=list(_CONNECT_ENVIRONMENTS.keys()),
        default="industrial",
        help="Target environment & safety guardrail profile",
    )
    p_conn.add_argument("--out", default="./graft-connect-cell", help="Output directory for the generated connect kit")
    p_conn.add_argument("--org", default="Graft Robotics Shop", help="Organization or shop name")
    p_conn.add_argument("--vault", action="store_true", help="Include opt-in Cloudflare D1 Fleet Vault push step")
    p_conn.add_argument(
        "--airgapped",
        action="store_true",
        help="ITAR/EAR 100%% air-gapped LAN mode (prohibits cloud LLMs & disables Vault)",
    )
    p_conn.add_argument("--json", action="store_true", help="Output structured JSON")
    p_conn.set_defaults(func=_cmd_connect)

    p_onb = sub.add_parser(
        "onboard",
        help="Guided offline self-serve cell onboarding wizard (ROBOT.md v1.1 + LLM coach + L0 self-test)",
    )
    p_onb.add_argument("--persona", choices=list(PERSONA_CHOICES), default=None, help="Cell persona profile")
    p_onb.add_argument("--mode", choices=list(MODE_CHOICES), default=None, help="Setup depth: quick or advanced")
    p_onb.add_argument("--quick", action="store_true", help="Shorthand for --mode quick")
    p_onb.add_argument("--advanced", action="store_true", help="Shorthand for --mode advanced")
    p_onb.add_argument("--out", default="./graft-cell", help="Output directory for generated cell folder")
    p_onb.add_argument("--org", default=None, help="Shop or organization name")
    p_onb.add_argument("--robot-name", default=None, help="Robot / cell identifier")
    p_onb.add_argument(
        "--hand-family",
        choices=list(HAND_FAMILY_CHOICES),
        default=None,
        help="6-family Hand HAL end-effector type",
    )
    p_onb.add_argument(
        "--ai-tier",
        choices=list(AI_TIER_CHOICES),
        default=None,
        help="Preferred AI coach runtime for photo-guided cell setup",
    )
    p_onb.add_argument(
        "--non-interactive",
        action="store_true",
        help="Skip interactive prompts and use flags + conservative defaults",
    )
    p_onb.add_argument(
        "--probe-hardware",
        action="store_true",
        help="Run strictly read-only device discovery via device_discovery.py (never commands motion)",
    )
    p_onb.add_argument(
        "--with-ros2",
        action="store_true",
        help="Also generate ROS 2 pre-flight launch bundle (`ros2/graft_ros2_gate.launch.py` & `ros2/graft_ros2_params.yaml`)",
    )
    p_onb.add_argument("--json", action="store_true", help="Output structured onboarding & self-test JSON")
    p_onb.set_defaults(func=_cmd_onboard)

    p_snap = sub.add_parser("snapshot", help="Capture hardware telemetry snapshot and optional MJCF patch")
    p_snap.add_argument("--dir", default=".")
    p_snap.add_argument("--live", action="store_true", help="Read live telemetry from SO-ARM101 serial bus")
    p_snap.add_argument("--port", default=None, help="Serial port (default: the port the gate drives)")
    p_snap.add_argument("--baud", type=int, default=1_000_000)
    p_snap.add_argument("--mjcf-in", help="Optional input MuJoCo MJCF XML to patch with measured dynamics")
    p_snap.add_argument("--mjcf-out", help="Output path for patched MuJoCo MJCF XML")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_chk = sub.add_parser("check", help="Run 4-stage deterministic gate and emit signed gate_receipt.json")
    p_chk.add_argument("--dir", default=".")
    p_chk.add_argument("--sim-only", action="store_true", help="Skip live bus probe; validate baseline & sim")
    p_chk.add_argument("--live", action="store_true", help="Probe live hardware bus for calibration drift")
    p_chk.add_argument("--port", default=None, help="Serial port (default: the port the gate drives)")
    p_chk.add_argument("--baud", type=int, default=1_000_000)
    p_chk.add_argument(
        "--skip-change-check",
        action="store_true",
        help="Bypass Change Check enforcement when foreseen_changes.yaml is present",
    )
    p_chk.add_argument("--json", action="store_true", help="Output full JSON receipt")
    p_chk.set_defaults(func=_cmd_check)

    p_why = sub.add_parser("why", help="Explain latest gate receipt failures and changed files")
    p_why.add_argument("--dir", default=".")
    p_why.set_defaults(func=_cmd_why)

    p_sign = sub.add_parser("sign", help="Re-sign ROBOT.md with the cell's existing key after an intended edit")
    p_sign.add_argument("--dir", default=".")
    p_sign.set_defaults(func=_cmd_sign)

    p_chg = sub.add_parser(
        "change",
        help="Record what changed in the cell since the last record, re-run the checks, and sign a change record",
    )
    p_chg.add_argument("action", nargs="?", default="record",
                       choices=["record", "log", "verify", "status", "confirm", "reject"],
                       help="record (default): write a record if anything changed; log: list records; verify: check "
                            "signatures and chain; status: may the cell run now; confirm/reject N: a person decides on a review")
    p_chg.add_argument("target", nargs="?", default=None, help="Record number for confirm or reject")
    p_chg.add_argument("--by", default=None, help="Name or role token of the person confirming or rejecting")
    p_chg.add_argument(
        "--approver-id",
        default=None,
        help="Approver identifier or pseudonymized role token (e.g. role:cell_tech_shift_a) for confirm/reject",
    )
    p_chg.add_argument(
        "--approver-key",
        default=None,
        help="Optional per-approver signing key (pqc-hybrid-v1 key file) to co-sign confirm/reject decisions",
    )
    p_chg.add_argument(
        "--approver-kid",
        default=None,
        help="Optional key ID for the per-approver signature (defaults to --approver-id)",
    )
    p_chg.add_argument(
        "--approver-pubkey",
        default=None,
        help="verify: approver public key file (JSON or PEM) or directory of approver public keys",
    )
    p_chg.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_chg.add_argument("--note", default=None, help="Why (kept in the record)")
    p_chg.add_argument("--dir", default=".")
    p_chg.add_argument("--live", action="store_true", help="Re-run the checks against the live arm (default: simulation)")
    p_chg.add_argument("--port", default=None, help="Serial port (default: the port the gate drives)")
    p_chg.add_argument("--baud", type=int, default=1_000_000)
    p_chg.add_argument("--no-gate", action="store_true", help="Record without re-running the checks (verdict is review)")
    p_chg.add_argument("--explain", action="store_true", help="Explain the directions and what the record does not decide")
    p_chg.add_argument(
        "--push-vault",
        action="store_true",
        help="Push newly written change record to Fleet Vault if GRAFT_VAULT_API_KEY is set (0 calls if unset)",
    )
    p_chg.add_argument("--vault-url", default=None, help="Override Fleet Vault changes API URL")
    p_chg.add_argument("--json", action="store_true")
    p_chg.set_defaults(func=_cmd_change)

    p_fs = sub.add_parser("foreseen", help="Declare the changes this cell's risk assessment foresaw (signed file)")
    p_fs.add_argument("action", choices=["init", "sign", "show"])
    p_fs.add_argument("--dir", default=".")
    p_fs.add_argument("--force", action="store_true", help="init: overwrite an existing file")
    p_fs.add_argument("--key", default=None, help="sign: a private key (JSON key file) other than the cell's (e.g. the integrator's)")
    p_fs.add_argument("--kid", default=None, help="sign: key id written in the signature")
    p_fs.add_argument("--json", action="store_true")
    p_fs.set_defaults(func=_cmd_foreseen)

    p_keys = sub.add_parser(
        "keys",
        help="Make or upgrade signing keys (pqc-hybrid-v1: Ed25519 + ML-DSA-65)",
    )
    keys_sub = p_keys.add_subparsers(dest="keys_cmd", required=True)
    p_kn = keys_sub.add_parser("new", help="Mint a new pqc-hybrid-v1 key pair (JSON key files, private file mode 0600)")
    p_kn.add_argument("--out", required=True, help="Private key file to write (e.g. .robot-gate/keys/robot_gate.key.json)")
    p_kn.add_argument("--pub", default=None, help="Public key file to write (default: <out> with .key. replaced by .pub.)")
    p_kn.add_argument("--force", action="store_true", help="Replace an existing key file")
    p_kn.set_defaults(func=_cmd_keys_new)
    p_ku = keys_sub.add_parser(
        "upgrade",
        help="Add an ML-DSA-65 half to an Ed25519 key, keeping the Ed25519 half and its kid",
    )
    p_ku.add_argument("--key", required=True, help="Existing private key (Ed25519 PEM or JSON key file)")
    p_ku.add_argument("--out", default=None, help="Hybrid private key file to write (default: <key> with .pem replaced by .json)")
    p_ku.add_argument("--pub", default=None, help="Public key file to write (default: <out> with .key. replaced by .pub.)")
    p_ku.set_defaults(func=_cmd_keys_upgrade)
    p_ks = keys_sub.add_parser("show", help="Show a key file's profile, Ed25519 kid and pq_kid (public facts only)")
    p_ks.add_argument("key", help="Public or private key file")
    p_ks.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ks.set_defaults(func=_cmd_keys_show)

    p_aud = sub.add_parser("verify-audit", help="Verify offline SHA-256 hash-chained audit ledger")
    p_aud.add_argument("--dir", default=".")
    p_aud.set_defaults(func=_cmd_verify_audit)

    p_audit = sub.add_parser("audit", help="Audit log upkeep")
    audit_sub = p_audit.add_subparsers(dest="audit_cmd", required=True)
    p_audit_rep = audit_sub.add_parser(
        "repair",
        help=(
            "Move torn audit lines (a write cut short by a power cut or a full disk) to a "
            ".torn.jsonl file and write an audit.repair row. Any other damage is refused and "
            "nothing is changed."
        ),
    )
    p_audit_rep.add_argument("--dir", default=".")
    p_audit_rep.add_argument("--json", action="store_true", help="Print the result as JSON")
    p_audit_rep.set_defaults(func=_cmd_audit_repair)

    p_rep = sub.add_parser(
        "verify-report",
        help="Verify a signed bounded-embodiment test run directory using bounded_embodiment.report.verify",
    )
    p_rep.add_argument("--run-dir", required=True, help="Path to bounded-embodiment run directory")
    p_rep.add_argument("--key", help="Public key (PEM or JSON key file) or lab keyring JSON")
    p_rep.add_argument("--json", action="store_true", help="Output verification result as JSON")
    p_rep.set_defaults(func=_cmd_verify_report)

    p_hook = sub.add_parser("install-hook", help="Install local git pre-commit hook (no cloud CI needed)")
    p_hook.add_argument("--dir", default=".")
    p_hook.set_defaults(func=_cmd_install_hook)

    p_sysd = sub.add_parser(
        "install-systemd",
        help="Generate a clean parameterized systemd unit file for on-robot deployment",
    )
    p_sysd.add_argument("--dir", required=True, help="Target robot-gate workspace directory")
    p_sysd.add_argument(
        "--port",
        type=int,
        default=DEFAULT_CONSOLE_PORT,
        help=f"Local listen port (default: {DEFAULT_CONSOLE_PORT})",
    )
    p_sysd.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_sysd.add_argument("--user", default=None, help="Optional Linux service user for a system unit (e.g. robot)")
    p_sysd.add_argument("--out", default=None, help="Write unit file to PATH (prints to stdout if omitted)")
    p_sysd.add_argument(
        "--user-unit",
        action="store_true",
        help="Write ~/.config/systemd/user/robot-gate.service (runs as you, absolute ExecStart) and reload the user manager",
    )
    p_sysd.add_argument("--now", action="store_true", help="With --user-unit: enable and start it")
    p_sysd.add_argument("--json", action="store_true", help="Output structured JSON")
    p_sysd.set_defaults(func=_cmd_install_systemd)

    p_srv = sub.add_parser("serve", help="Run offline on-robot FastAPI harness + Graft Cell Console")
    p_srv.add_argument("--dir", default=".")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=DEFAULT_CONSOLE_PORT)
    p_srv.add_argument(
        "--watchdog-url",
        default=None,
        help="Optional Rust graft-watchdog URL (overrides GRAFT_WATCHDOG_URL; auto-enables background heartbeat pusher)",
    )
    p_srv.add_argument(
        "--no-watchdog-pusher",
        action="store_true",
        help="Disable automatic WatchdogHeartbeatPusher even when GRAFT_WATCHDOG_URL is configured",
    )
    p_srv.add_argument(
        "--open",
        action="store_true",
        help="Open the local Graft Cell Console in your default browser after startup",
    )
    p_srv.add_argument(
        "--tls",
        action="store_true",
        help="Serve HTTPS with a self-signed certificate made on first run (fingerprint printed here only)",
    )
    p_srv.add_argument(
        "--tls-san",
        action="append",
        metavar="NAME_OR_IP",
        help="Extra host name or IP for the certificate (repeatable)",
    )
    p_srv.add_argument(
        "--watch-origin",
        action="append",
        metavar="ADDRESS",
        help="A web page, by its exact address, that may read the status and stop the robot, nothing else "
        "(repeatable; none by default)",
    )
    p_srv.add_argument(
        "--network-token",
        nargs="?",
        const="keep",
        choices=("keep", "new"),
        help="With --host on the network, in place of GRAFT_API_TOKEN: keep the token other devices send in a file "
        "only the gate's account can read. Made and shown once on first use; 'new' replaces it",
    )
    p_srv.set_defaults(func=_cmd_serve)

    p_bench = sub.add_parser(
        "bench",
        help="Run a robot from a web page, film it from any camera (phone, webcam), and sign one record",
        description=(
            "Graft Bench. Without --run it is a demo: a simulated arm whose every move is checked "
            "before it runs (try `robot-gate bench --open`). With --check/--run it wraps your own "
            "hardware scripts and forwards typed confirmations from the page. Not an emergency stop."
        ),
    )
    p_bench.add_argument("--open", action="store_true", help="Open the page in your browser")
    p_bench.add_argument("--lan", action="store_true",
                         help="Serve HTTPS on your network so a phone can join as a camera (self-signed certificate)")
    p_bench.add_argument("--host", default="127.0.0.1")
    p_bench.add_argument("--port", type=int, default=None, help="Default 8765, or the next free port")
    p_bench.add_argument("--out", default="graft-bench", help="Directory for run folders (default ./graft-bench)")
    p_bench.add_argument("--camera", action="append", metavar="DEVICE",
                         help="Also record a camera attached to this machine: /dev/video0 or /dev/video0=Wrist camera (repeatable)")
    p_bench.add_argument("--check", default=None, metavar="CMD",
                         help="Read-only check to run first; must exit 0 ({out} is the run folder)")
    p_bench.add_argument("--run", default=None, metavar="CMD",
                         help="The run itself ({out} is the run folder). Omit for the demo")
    p_bench.add_argument("--confirm-pattern", default=r"Type '([A-Za-z]+)'",
                         help="Regex for the run's confirmation question; group 1 is the expected word")
    p_bench.add_argument("--pause-service", action="append", metavar="UNIT",
                         help="systemd --user unit to stop for the run and restart after (repeatable)")
    p_bench.add_argument("--cwd", default=None, help="Working directory for --check and --run")
    p_bench.add_argument("--robot", default=None, help="Robot name shown on the page and in the record")
    p_bench.add_argument("--key", default=None, help="Private key file (ML-DSA-65 + Ed25519 JSON) to sign with; default a one-off key")
    p_bench.add_argument("--verify", default=None, metavar="DIR", help="Verify a run folder offline and exit")
    p_bench.add_argument("--video", default=None, metavar="DIR",
                         help="Make a finished video (wide and vertical) and stills from a run folder, then exit")
    p_bench.add_argument("--video-out", default=None, metavar="DIR", help="With --video: output folder (default DIR-media)")
    p_bench.add_argument("--formats", default="wide,vertical", help="With --video: wide, vertical or both")
    p_bench.add_argument("--main-camera", default=None, help="With --video: camera id to use as the main picture")
    p_bench.add_argument("--story", default="graft", choices=["graft", "eu", "none"],
                         help="With --video: graft adds the opening and closing story cards (eu: EU Machinery Regulation framing); none keeps title and end only")
    p_bench.add_argument("--trusted-key", default=None, help="With --verify: public key file (JSON or PEM) the record must be signed with")
    p_bench.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_bench.set_defaults(func=_cmd_bench)

    p_demo = sub.add_parser(
        "demo",
        help="Initialize a signed cell, run gate, and open Graft Cell Console (or `--ros2` zero-ROS demo)",
    )
    p_demo.add_argument(
        "--dir",
        default=None,
        help="Target workspace directory (defaults to ./graft-demo with --ros2, or ./.robot-gate-demo otherwise)",
    )
    p_demo.add_argument(
        "--tmp",
        action="store_true",
        help="Use an ephemeral temporary directory in /tmp instead of ./graft-demo (for `--ros2`)",
    )
    p_demo.add_argument("--preset", choices=sorted(PRESET_EMBODIMENTS), default="fairino-fr5")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=DEFAULT_CONSOLE_PORT)
    p_demo.add_argument(
        "--open",
        action="store_true",
        help="Open the local Graft Cell Console in your default browser after startup",
    )
    p_demo.add_argument(
        "--ros2",
        action="store_true",
        help="Run <10s zero-ROS-install UR5e ROS 2 boundary + compliance pack demo (no server/hardware needed)",
    )
    p_demo.add_argument(
        "--serve",
        action="store_true",
        help="After `--ros2` demo completes, launch the local Graft Cell Console on that workspace",
    )
    p_demo.add_argument("--json", action="store_true", help="Output structured JSON (for `--ros2` demo)")
    p_demo.set_defaults(func=_cmd_demo)

    p_mcp = sub.add_parser("mcp", help="Run zero-dependency MCP stdio server for Claude / Gemini / Codex")
    p_mcp.add_argument("--dir", default=".")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_mcp_cfg = sub.add_parser("mcp-config", help="Print drop-in MCP JSON config for Claude Code / Antigravity")
    p_mcp_cfg.add_argument("--dir", default=".")
    p_mcp_cfg.set_defaults(func=_cmd_mcp_config)

    p_packs = sub.add_parser("packs", help="List or install vertical Job Skill Packs matched to robot + job")
    packs_sub = p_packs.add_subparsers(dest="packs_cmd", required=True)
    p_pl = packs_sub.add_parser("list", help="List available Skill Packs")
    p_pl.add_argument("--robot", default=None, help="Filter by robot (e.g. ur5e, asimov-1, so-arm101)")
    p_pl.add_argument("--job", default=None, help="Filter by job (e.g. cnc, logistics, kitting, agriculture)")
    p_pl.add_argument("--json", action="store_true")
    p_pl.set_defaults(func=_cmd_packs_list)

    p_pi = packs_sub.add_parser("install", help="Scaffold a robot workspace from a vertical Skill Pack")
    p_pi.add_argument("pack_id", choices=sorted(SKILL_PACK_CATALOG))
    p_pi.add_argument("--dir", required=True, help="Target workspace directory")
    p_pi.add_argument("--org", default="Graft Robotics Shop")
    p_pi.add_argument("--sign", action="store_true", default=True, help="Sign ROBOT.md (ML-DSA-65 + Ed25519)")
    p_pi.add_argument("--json", action="store_true")
    p_pi.set_defaults(func=_cmd_packs_install)

    p_dev = sub.add_parser("devices", help="Discover local and LAN devices (Wi-Fi, webcams, audio, LiDAR, buses)")
    dev_sub = p_dev.add_subparsers(dest="dev_cmd", required=True)
    p_ds = dev_sub.add_parser("scan", help="Scan authorized local hardware and LAN mDNS/neighbor devices")
    p_ds.add_argument("--local-only", action="store_true")
    p_ds.add_argument("--lan-only", action="store_true")
    p_ds.add_argument("--json", action="store_true")
    p_ds.set_defaults(func=_cmd_devices_scan)

    p_set = sub.add_parser(
        "set",
        help="L0_OBSERVE rehearsal (motors locked) & Rust graft-core + Hand HAL verification for RoboCurve SET tasks",
    )
    p_set.add_argument(
        "--arm",
        choices=list(ARM_SETUPS.keys()),
        default="so_arm101_home",
        help="Portable arm preset to verify against",
    )
    p_set.add_argument(
        "--task",
        choices=[*SET_TASK_ORDER, "all"],
        default="all",
        help="RoboCurve SET task to verify (or 'all' for all 6 tasks)",
    )
    p_set.add_argument(
        "--export-bundle",
        default=None,
        help="Optional file path to export an RFC 8785 SHA-256 signed portable SET bundle JSON",
    )
    p_set.add_argument("--json", action="store_true", help="Output structured verification JSON")
    p_set.set_defaults(func=_cmd_set)

    p_plan = sub.add_parser(
        "plan",
        help="Deterministic Shop Swarm & CapEx ROI planner (bottlenecks, utilization, payback, recommendations)",
    )
    p_plan.add_argument(
        "--acquired",
        default="",
        help="Comma-separated owned shop assets and/or baseline CNC machines (e.g. haas_vf2,auto_vise)",
    )
    p_plan.add_argument(
        "--budget",
        type=float,
        default=None,
        help="Optional maximum CapEx budget in USD for --recommend filtering",
    )
    p_plan.add_argument(
        "--hourly-rate",
        type=float,
        default=110.0,
        help="CNC shop spindle billing rate in USD/hour (default: 110.0)",
    )
    p_plan.add_argument(
        "--shifts",
        type=float,
        default=2.0,
        help="Target shifts per day, 0 < shifts <= 3.0 (default: 2.0)",
    )
    p_plan.add_argument(
        "--recommend",
        action="store_true",
        help="Rank highest-ROI next acquisitions within --budget and detect prerequisite unlocks",
    )
    p_plan.add_argument("--json", action="store_true", help="Output structured planner JSON")
    p_plan.set_defaults(func=_cmd_plan)

    p_ros2 = sub.add_parser(
        "ros2-bridge",
        help="Generate ROS 2 launch bundles or run the ROS 2 pre-flight boundary interceptor node",
    )
    p_ros2.add_argument("--dir", default=".", help="Workspace containing ROBOT.md, gate.yaml, and .robot-gate/")
    p_ros2.add_argument(
        "--generate-bundle",
        "--emit-launch",
        dest="generate_bundle",
        default=None,
        metavar="OUT_DIR",
        help="Emit graft_ros2_gate.launch.py, graft_ros2_params.yaml, and README_ROS2.md into OUT_DIR",
    )
    p_ros2.add_argument(
        "--stack",
        choices=["moveit2", "ur", "fr5", "xarm"],
        default="moveit2",
        help="Target ROS 2 robot stack remapping preset (default: moveit2)",
    )
    p_ros2.add_argument("--embodiment", default=None, help="Embodiment name declared in ROBOT.md")
    p_ros2.add_argument("--frame-id", default=None, help="Expected base reference frame_id (bundle default: base_link)")
    p_ros2.add_argument("--node-name", default="graft_ros2_gate", help="ROS 2 node name (default: graft_ros2_gate)")
    p_ros2.add_argument(
        "--params",
        "--params-file",
        dest="params",
        default=None,
        help="Optional path to graft_ros2_params.yaml",
    )
    p_ros2.add_argument(
        "--mode",
        choices=["shadow", "enforce", "live"],
        default="shadow",
        help="Operational mode: `shadow` (L0_OBSERVE zero physical republish) or `enforce` (Trust Ladder gated)",
    )
    p_ros2.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ros2.set_defaults(func=_cmd_ros2_bridge)

    p_comp = sub.add_parser(
        "compliance-pack",
        help="Generate or offline-verify an ISO 10218:2025 & EU 2023/1230 compliance dossier bundle",
    )
    p_comp.add_argument("--dir", default=".", help="Target robot-gate workspace directory")
    p_comp.add_argument(
        "--out",
        default=None,
        help="Output directory or .zip file path (default: <dir>/.robot-gate/compliance_pack)",
    )
    p_comp.add_argument(
        "--zip-name",
        default=None,
        help=f"Override ZIP filename (default: {DEFAULT_ZIP_FILENAME})",
    )
    p_comp.add_argument("--org", default=None, help="Organization name override for the compliance dossier")
    p_comp.add_argument("--embodiment", default=None, help="Embodiment name override")
    p_comp.add_argument("--integrator", default=None, help="Company that commissioned the cell; signed into the cell passport")
    p_comp.add_argument("--engineer", default=None, help="Commissioning engineer's name (with --integrator)")
    p_comp.add_argument("--commissioned", default=None, help="Commissioning date YYYY-MM-DD (with --integrator; default today)")
    p_comp.add_argument("--partner-id", default=None, help="Your Graft partner id, if you have one (with --integrator)")
    p_comp.add_argument("--rrn", default=None, help="The robot's RRF Robot Registration Number (default: `rrn` in ROBOT.md)")
    p_comp.add_argument(
        "--profile",
        default=None,
        choices=["standard", EU_PROFILE_NAME],
        help=f"Optional structured compliance profile (e.g. '{EU_PROFILE_NAME}' for Annex IV, Annex V drafts, ISO 12100 CSV, hardware boundary)",
    )
    p_comp.add_argument(
        "--boundary",
        default=None,
        metavar="PATH",
        help="Optional path to hardware_safety_boundary.json declaration",
    )
    p_comp.add_argument(
        "--lang",
        default="en",
        choices=list(SUPPORTED_PACK_LANGUAGES),
        help="Language for executive summary and dossier headers (en, de, fr; default: en)",
    )
    p_comp.add_argument(
        "--verify",
        default=None,
        metavar="PATH",
        help="Offline fail-closed verification of a compliance pack ZIP or directory",
    )
    p_comp.add_argument("--json", action="store_true", help="Output structured JSON")
    p_comp.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_comp.set_defaults(func=_cmd_compliance_pack)

    from .handover_wizard import HANDOVER_PRESET_CHOICES

    p_handover = sub.add_parser(
        "handover",
        help="1-command offline commissioning handover bundle (L0_OBSERVE, EU 2023/1230 pack, signed passport, buyer guide)",
    )
    p_handover.add_argument("--dir", default=".", help="Target cell workspace directory (auto-initialized in L0_OBSERVE if empty)")
    p_handover.add_argument(
        "--preset",
        choices=list(HANDOVER_PRESET_CHOICES),
        default="ur5e",
        help="Robot preset when auto-initializing a new workspace (default: ur5e)",
    )
    p_handover.add_argument("--org", default=None, help="Organization name for ROBOT.md and dossier (defaults to --integrator)")
    p_handover.add_argument("--integrator", default=None, help="Systems integrator company name signed into Cell Passport")
    p_handover.add_argument("--engineer", default=None, help="Commissioning engineer name")
    p_handover.add_argument("--commissioned", default=None, help="Commissioning date YYYY-MM-DD (default: today UTC)")
    p_handover.add_argument("--partner-id", default=None, help="Optional Graft partner id")
    p_handover.add_argument("--rrn", default=None, help="Optional RRF Robot Registration Number (RRN-XXXXXXXXXXXX)")
    p_handover.add_argument("--kid", default="commissioning-1", help="Signing key id when auto-initializing a workspace")
    p_handover.add_argument(
        "--risk-assessment-ref",
        default=None,
        help="Risk assessment document reference for auto-generated foreseen_changes.yaml",
    )
    p_handover.add_argument(
        "--boundary",
        default=None,
        metavar="PATH",
        help="Optional path to hardware_safety_boundary.json declaration",
    )
    p_handover.add_argument(
        "--lang",
        default="en",
        choices=list(SUPPORTED_PACK_LANGUAGES),
        help="Language for EU 2023/1230 pack and buyer guide (en, de, fr; default: en)",
    )
    p_handover.add_argument(
        "--out",
        default=None,
        help="Output folder or .zip path (default: <dir>/handover-bundle + <dir>/handover-bundle.zip)",
    )
    p_handover.add_argument(
        "--sim-only",
        action="store_true",
        default=True,
        help="Run strictly offline read-only L0_OBSERVE simulation gate (default: enabled, 0%% motor motion)",
    )
    p_handover.add_argument(
        "--verify",
        default=None,
        metavar="PATH",
        help="Offline fail-closed verification of an existing handover folder or handover-bundle.zip",
    )
    p_handover.add_argument(
        "--require-pq",
        action="store_true",
        help="Require post-quantum hybrid signatures (pqc-hybrid-v1: ML-DSA-65 + Ed25519)",
    )
    p_handover.add_argument("--force", action="store_true", help="Overwrite an existing non-empty --out directory")
    p_handover.add_argument("--json", action="store_true", help="Output structured JSON")
    p_handover.set_defaults(func=_cmd_handover)

    p_vault = sub.add_parser(
        "vault",
        help="Opt-in Hosted Fleet Receipt Vault sync & multi-robot drift status (zero phone-home when key unset)",
    )
    vault_sub = p_vault.add_subparsers(dest="vault_cmd", required=True)

    p_vp = vault_sub.add_parser(
        "push",
        help="Push latest signed gate_receipt.json to the Hosted Fleet Vault (opt-in via GRAFT_VAULT_API_KEY)",
    )
    p_vp.add_argument("--dir", default=".", help="Workspace directory or gate_receipt.json path")
    p_vp.add_argument("--robot-id", default=None, help="Override robot identifier")
    p_vp.add_argument("--cell-name", default=None, help="Optional shop/cell label")
    p_vp.add_argument("--standard", default=None, help="Compliance standard label (default: ISO-10218:2025,EU-2023/1230)")
    p_vp.add_argument("--vault-url", default=None, help="Override Vault API URL")
    p_vp.add_argument("--json", action="store_true", help="Output structured JSON")
    p_vp.set_defaults(func=_cmd_vault_push)

    p_vs = vault_sub.add_parser(
        "status",
        help="Fetch Hosted Fleet Vault summary, recent receipts, and active drift alerts",
    )
    p_vs.add_argument("--limit", type=int, default=25, help="Maximum receipts to fetch (1-100, default: 25)")
    p_vs.add_argument("--robot-id", default=None, help="Filter by robot_id")
    p_vs.add_argument("--vault-url", default=None, help="Override Vault API URL")
    p_vs.add_argument("--json", action="store_true", help="Output structured JSON")
    p_vs.set_defaults(func=_cmd_vault_status)

    p_vc = vault_sub.add_parser(
        "push-changes",
        help="Push signed Change Check record(s) to Hosted Fleet Vault (POST /api/vault/changes; opt-in via GRAFT_VAULT_API_KEY)",
    )
    p_vc.add_argument("--dir", default=".", help="Workspace directory or change record JSON path")
    p_vc.add_argument("--seq", type=int, default=None, help="Specific change record sequence number (default: latest)")
    p_vc.add_argument("--all", action="store_true", help="Push every record in .robot-gate/changes/ in sequence order")
    p_vc.add_argument("--robot-id", default=None, help="Override robot identifier")
    p_vc.add_argument("--cell-name", default=None, help="Optional shop/cell label")
    p_vc.add_argument("--vault-url", default=None, help="Override Vault changes API URL")
    p_vc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_vc.set_defaults(func=_cmd_vault_push_changes)

    p_phone = sub.add_parser(
        "phone",
        help="The phone link: robot-gate's own HTTPS listener for paired phones on this network",
    )
    phone_sub = p_phone.add_subparsers(dest="phone_cmd", required=True)

    def _phone_common(p: argparse.ArgumentParser, *, json_flag: bool = True, state: bool = True) -> None:
        p.add_argument("--dir", default=None, help="Cell folder (default: the running gate's, else .)")
        p.add_argument(
            "--gate-port",
            type=int,
            default=8785,
            metavar="N",
            help="Port of the gate on this computer, always 127.0.0.1 (default: 8785)",
        )
        if state:
            p.add_argument(
                "--state-dir",
                default=None,
                metavar="DIR",
                help="The phone link's own folder: certificate, listen.json, pairing window "
                "(default: <cell>/.robot-gate/phone)",
            )
        if json_flag:
            p.add_argument("--json", action="store_true", help="Output structured JSON")

    def _phone_listen(p: argparse.ArgumentParser) -> None:
        p.add_argument("--port", type=int, default=8795, help="Port phones connect to (default: 8795)")
        p.add_argument(
            "--bind",
            default="lan",
            metavar="ADDRESS",
            help="Address to listen on (default: the LAN address of the default route, refused when it is in the "
            "tailnet range or on an interface whose name marks a VPN, tunnel or container; an address given here "
            "is used as given, but never 0.0.0.0 or ::)",
        )
        p.add_argument(
            "--bearers-file",
            default=None,
            metavar="PATH",
            help="The gate's bearer file the link checks phones against "
            "(default: <cell>/.robot-gate/device_bearers.json)",
        )
        p.add_argument("--host", default=None, metavar="NAME", help="Name phones are given (default: <hostname>.local when it answers by mDNS)")
        p.add_argument("--ip", default=None, metavar="ADDRESS",
                       help="Give phones this IPv4 address instead of a name (the address the link listens on)")
        p.add_argument(
            "--surface",
            action="append",
            default=None,
            metavar="NAME",
            help="An app's own name for a person on the phone (repeatable; default: hearaura-cockpit; "
            "'phone' always works)",
        )
        p.add_argument(
            "--model-surface",
            action="append",
            default=None,
            metavar="NAME",
            help="An app's prefix for a model proposing a dry run through the phone (repeatable; "
            "default: hearaura-bob; 'phone' always works)",
        )

    p_pon = phone_sub.add_parser(
        "on", help="Turn the phone link on: make its certificate, start its service, print the address phones use"
    )
    _phone_common(p_pon)
    _phone_listen(p_pon)
    p_pon.add_argument(
        "--new-certificate",
        action="store_true",
        help="Replace the phone link's certificate. Every phone must pair again",
    )
    p_pon.add_argument(
        "--camera",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Let paired phones view the robot's camera (one frame at a time, never stored): writes "
        "phone_link: camera: true to gate.yaml and starts the link with frames. --no-camera writes camera: "
        "false. Without either, the camera turns on when the gate has a camera source and gate.yaml does not "
        "say false. gate.yaml is changed only while the robot is not armed",
    )
    p_pon.set_defaults(func=_cmd_phone_on)

    p_poff = phone_sub.add_parser(
        "off",
        help="Turn the phone link off. Phones can no longer reach this robot, including their HOLD button",
    )
    _phone_common(p_poff)
    p_poff.set_defaults(func=_cmd_phone_off)

    p_pst = phone_sub.add_parser(
        "status",
        help="Show whether the phone link is on, its address, the paired phones and the approvers (public facts only)",
    )
    _phone_common(p_pst)
    p_pst.set_defaults(func=_cmd_phone_status)

    p_pls = phone_sub.add_parser(
        "list", help="List paired phones and the approver count (public facts only; phone status shows them too)"
    )
    _phone_common(p_pls, state=False)
    p_pls.set_defaults(func=_cmd_phone_list)

    p_prm = phone_sub.add_parser(
        "remove",
        help="Revoke a phone's access. It can still send HOLD. Its approver key stays in ROBOT.md "
        "(a person at the robot only)",
    )
    p_prm.add_argument("device_id", metavar="ID", help="Device id from robot-gate phone status")
    _phone_common(p_prm, json_flag=False, state=False)
    p_prm.add_argument(
        "--ask-token",
        action="store_true",
        help="Ask for the gate's clear token (not shown) instead of reading the file the gate writes",
    )
    p_prm.set_defaults(func=_cmd_phone_remove)

    p_ppr = phone_sub.add_parser(
        "pair",
        help="Pair a phone and make it an approver: scan the QR shown here, then type the match code the "
        "phone shows (a person at the robot only)",
    )
    _phone_common(p_ppr, json_flag=False)
    _phone_listen(p_ppr)
    p_ppr.add_argument(
        "--text",
        action="store_true",
        help="Also print the pairing link under the QR (for pasting into HearAura)",
    )
    p_ppr.add_argument(
        "--ask-token",
        action="store_true",
        help="Ask for the gate's clear token (not shown) instead of reading the file the gate writes",
    )
    p_ppr.add_argument(
        "--camera",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Let paired phones view the robot's camera: writes phone_link: camera: true to gate.yaml "
        "(--no-camera writes false). Without either, the camera turns on when the gate has a camera source "
        "and gate.yaml does not say false. Never while the robot is armed",
    )
    p_ppr.set_defaults(func=_cmd_phone_pair)

    p_psv = phone_sub.add_parser("serve", help="Run the phone link in the foreground (what its service runs)")
    _phone_common(p_psv, json_flag=False)
    _phone_listen(p_psv)
    p_psv.add_argument(
        "--gate-uid",
        type=int,
        default=None,
        metavar="UID",
        help="The user id the gate runs as, when the link runs as another user (default: this user)",
    )
    p_psv.add_argument(
        "--pose",
        action="append",
        default=None,
        metavar="NAME",
        help="Accept only these named poses in a move (repeatable; default: the gate decides)",
    )
    p_psv.add_argument(
        "--camera",
        action="store_true",
        help="Let the link pass camera frames to paired phones. The camera is on only while gate.yaml "
        "says phone_link: camera: true; this flag alone turns nothing on",
    )
    p_psv.set_defaults(func=_cmd_phone_serve)

    p_status = sub.add_parser(
        "status",
        help="One-screen read-only cell status: gate, service, signature, audit, stop means, changes, hardware, phone link, and next step",
    )
    _phone_common(p_status)
    p_status.add_argument("--details", action="store_true", help="Also print every fact, one line each")
    p_status.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 unless the gate is also running and ready for bounded moves",
    )
    p_status.set_defaults(func=_cmd_status)

    p_setup = sub.add_parser(
        "setup",
        help="Idempotent 6-stage cell setup: signed init, serial port pin, stop means, baseline change record, service, and go-live handoff",
    )
    p_setup.add_argument("--dir", default=".", help="Target cell folder (default: .)")
    p_setup.add_argument("--preset", choices=sorted(PRESET_EMBODIMENTS), default="so-arm101", help="Robot preset when initializing a new cell")
    p_setup.add_argument("--org", default="Graft Robotics", help="Organization name for ROBOT.md")
    p_setup.add_argument("--kid", default="local-dev-1", help="Signing key id when creating a new cell")
    p_setup.add_argument("--gate-port", type=int, default=DEFAULT_CONSOLE_PORT, metavar="N", help=f"Gate loopback port (default: {DEFAULT_CONSOLE_PORT})")
    p_setup.add_argument("--stop-means", default=None, help="hardwired_estop, power_switch, battery_or_unplug, or none")
    p_setup.add_argument("--stop-reason", default=None, help="Reason from the risk assessment for --stop-means")
    p_setup.add_argument("--by", default=None, metavar="NAME", help="Person recording the stop means")
    p_setup.add_argument("--no-service", action="store_true", help="Do not install or start a systemd user service")
    p_setup.add_argument("--no-change-baseline", action="store_true", help="Skip recording the initial Change Check baseline (#1)")
    p_setup.add_argument("--no-pin-serial", action="store_true", help="Do not pin a detected /dev/serial/by-id USB adapter in gate.yaml")
    p_setup.add_argument("--check", action="store_true", help="Read-only setup checklist; change nothing (works in AI agent sessions)")
    p_setup.add_argument("--yes", action="store_true", help="Accept default [Y/n] prompts during setup")
    p_setup.add_argument("--json", action="store_true", help="Output structured JSON (read-only)")
    p_setup.set_defaults(func=_cmd_setup)

    p_upg = sub.add_parser(
        "upgrade",
        help="Repeatable in-place upgrade: detects the cell service, refuses while armed, runs uv tool install, tightens secrets, restarts, and verifies health",
    )
    _phone_common(p_upg)
    p_upg.add_argument("--version", default=None, metavar="VER", help="Pin a specific robot-gate version (default: latest)")
    p_upg.add_argument("--from-path", default=None, metavar="DIR", help="Install from a local robot-gate checkout directory instead of PyPI")
    p_upg.add_argument("--extras", default="robot", help="Package extras to install (default: robot; pass 'none' for bare package)")
    p_upg.add_argument("--service", default=None, metavar="UNIT", help="Override detected systemd user service unit name")
    p_upg.add_argument("--check", action="store_true", help="Read-only dry run showing detected service, HOLD state, and exact commands")
    p_upg.add_argument("--yes", action="store_true", help="Skip the [y/N] confirmation prompt (still requires a person at the robot terminal)")
    p_upg.set_defaults(func=_cmd_upgrade)

    p_glv = sub.add_parser(
        "go-live",
        help="The checklist before a real move: does what a command can do, says what is left "
        "(read only without a terminal, or with --check or --json)",
    )
    _phone_common(p_glv)
    p_glv.add_argument(
        "--check",
        action="store_true",
        help="Only print the checklist; change nothing (exit 0 when ready, 1 when not)",
    )
    p_glv.add_argument("--details", action="store_true", help="Also print every fact go-live read, one line each")
    p_glv.set_defaults(func=_cmd_go_live)

    p_hold = sub.add_parser(
        "hold",
        help="Send a software HOLD to the gate now, with no question (0 PL/SIL; never a stop means: use the stop "
        "means ROBOT.md declares). hold release lets it go",
        description="Send a software HOLD to the gate now, with no question. HOLD stops the next move, not the one "
        "under way. Without --dir: the cell of this folder, else every cell whose gate runs on this computer. Exit "
        "code 0 only when the gate confirmed the HOLD and every stop step worked. Only a person at the robot "
        "releases it: robot-gate hold release.",
    )

    def _hold_flags(p: argparse.ArgumentParser, **default: Any) -> None:
        # Their own names: a subcommand's defaults would write over the values given before it.
        p.add_argument("--dir", dest="hold_dir", help="Cell folder (default: this folder's cell, else every "
                       "running one)", **default)
        p.add_argument("--gate-port", dest="hold_gate_port", type=int, metavar="N",
                       help="Port of the gate on this computer, always 127.0.0.1 (default: 8785)",
                       **(default or {"default": 8785}))
        p.add_argument("--reason", dest="hold_reason", metavar="TEXT", help="Why, for the audit log", **default)
        p.add_argument("--json", dest="hold_json", action="store_true", help="Output structured JSON", **default)

    _hold_flags(p_hold)
    p_hold.set_defaults(func=_cmd_hold)
    hold_sub = p_hold.add_subparsers(dest="hold_cmd", required=False)
    _hold_flags(hold_sub.add_parser("now", help="The same as robot-gate hold"), default=argparse.SUPPRESS)
    p_hrl = hold_sub.add_parser(
        "release",
        help="Release a latched HOLD (a person at the robot, with the stop means ROBOT.md declares within "
        "reach). Finds the gate's clear token itself and never shows it. The motors stay locked",
    )
    _phone_common(p_hrl, json_flag=False, state=False)
    p_hrl.add_argument("--by", default=None, metavar="NAME", help="Your name, for the audit log (asked when not given)")
    p_hrl.set_defaults(func=_cmd_hold_release)

    p_est = sub.add_parser("estop", help="The red hardwired E-stop that ROBOT.md declares")
    est_sub = p_est.add_subparsers(dest="estop_cmd", required=True)
    p_esa = est_sub.add_parser(
        "add",
        help="Declare the red E-stop in ROBOT.md and re-sign it. Voids the live check and the E-stop "
        "statement (a person at the robot only)",
    )
    _phone_common(p_esa, json_flag=False, state=False)
    p_esa.add_argument("--label", default=None, help="Its name, for example: Red E-stop on the bench")
    p_esa.add_argument("--location", default=None, help="Where it is, for example: bench edge, left of the arm")
    p_esa.set_defaults(func=_cmd_estop_add)

    p_stm = sub.add_parser(
        "stop-means",
        help="How a person stops this robot (ROBOT.md safety.stop_means): a hardwired E-stop, the power "
        "switch, unplugging it, or no stop device as the risk assessment decided",
    )
    stm_sub = p_stm.add_subparsers(dest="stop_means_cmd", required=True)
    p_sms = stm_sub.add_parser(
        "set",
        help="Record the stop means in ROBOT.md and re-sign it. Voids the live check and the stop statement "
        "(a person at the robot only; refused in an AI agent session and while armed)",
    )
    _phone_common(p_sms, json_flag=False, state=False)
    p_sms.add_argument("--kind", default=None,
                       help="hardwired_estop, power_switch, battery_or_unplug or none (asked when not given)")
    p_sms.add_argument("--reason", default=None,
                       help="The decision from the risk assessment (required for none; asked when not given)")
    p_sms.add_argument("--by", default=None, metavar="NAME", help="Who decided (asked when not given)")
    p_sms.set_defaults(func=_cmd_stop_means_set)

    p_bnd = sub.add_parser(
        "boundary",
        help="Initialize or validate hardware_safety_boundary.json (ISO 13850 / ISO 13849-1 / 0 PL/SIL software declaration)",
    )
    p_bnd.add_argument("action", choices=["init", "check"])
    p_bnd.add_argument("--dir", default=".", help="Workspace directory")
    p_bnd.add_argument("--path", default=None, help="Explicit hardware_safety_boundary.json file path")
    p_bnd.add_argument("--embodiment", default=None, help="Embodiment name override (init)")
    p_bnd.add_argument("--org", default=None, help="Organization legal name (init)")
    p_bnd.add_argument("--rrn", default=None, help="Optional RRN (init)")
    p_bnd.add_argument("--strict", action="store_true", help="Fail check if draft_template or REPLACE: placeholders remain")
    p_bnd.add_argument("--force", action="store_true", help="Overwrite existing file (init)")
    p_bnd.add_argument("--json", action="store_true", help="Output structured JSON")
    p_bnd.set_defaults(func=_cmd_boundary)

    p_cra = sub.add_parser(
        "cra",
        help="CRA (EU) 2024/2847 SBOM/OpenVEX generator and ISO 10218-1/-2:2025 Cl. 5.1.16/5.2.16 hardening check",
    )
    p_cra.add_argument("cra_action", choices=["hardening-check", "sbom"])
    p_cra.add_argument("--dir", default=".", help="Workspace directory")
    p_cra.add_argument("--bind-host", default="127.0.0.1", help="hardening-check: configured local console bind host")
    p_cra.add_argument("--out", default=None, help="sbom: output directory for bom.cdx.json, bom.spdx.json, vex.openvex.json")
    p_cra.add_argument("--json", action="store_true", help="Output structured JSON")
    p_cra.set_defaults(func=_cmd_cra)

    p_ev = sub.add_parser(
        "evidence-export",
        help="Export or verify a Directive (EU) 2024/2853 (PLD) Art. 9(4) incident evidence bundle with optional trade-secret redaction",
    )
    p_ev.add_argument("--dir", default=".", help="Workspace directory")
    p_ev.add_argument("--since", default=None, help="Start of UTC ISO window (e.g. 2026-12-01T00:00:00Z)")
    p_ev.add_argument("--until", default=None, help="End of UTC ISO window")
    p_ev.add_argument("--redact-secrets", action="store_true", help="Replace sensitive fields with Art. 9(4) SHA-256 redaction tombstones")
    p_ev.add_argument("--redact-field", action="append", default=[], help="Additional field name to redact (repeatable)")
    p_ev.add_argument("--witness", default=None, help="Optional witness heads JSONL path")
    p_ev.add_argument("--out", default=None, help="Output bundle path (default: <dir>/.robot-gate/pld_evidence_bundle.json)")
    p_ev.add_argument("--verify", default=None, metavar="PATH", help="Offline verify an existing PLD evidence bundle JSON")
    p_ev.add_argument("--pubkey", default=None, help="verify: optional public key file (pqc-hybrid-v1 JSON or Ed25519 PEM)")
    p_ev.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_ev.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ev.set_defaults(func=_cmd_evidence_export)

    p_spoc = sub.add_parser(
        "spoc",
        help="Single Point of Control (SPOC) authority lease (ISO 10218-2:2025; denies AI/MCP/ROS 2 when teach_pendant/safety_plc holds control)",
    )
    p_spoc.add_argument("spoc_action", choices=["status", "claim", "release"])
    p_spoc.add_argument("--dir", default=".", help="Workspace directory")
    p_spoc.add_argument("--holder", default=None, choices=sorted(VALID_SPOC_HOLDERS), help="claim: exclusive authority holder")
    p_spoc.add_argument("--requester", default="ai_planner", help="status: requester to check authority for (default: ai_planner)")
    p_spoc.add_argument("--by", default=None, help="Actor name or pseudonymized role token")
    p_spoc.add_argument("--ttl-s", type=int, default=3600, help="claim: lease duration in seconds (default: 3600)")
    p_spoc.add_argument("--reason", default="", help="Reason recorded in lease")
    p_spoc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_spoc.set_defaults(func=_cmd_spoc)

    p_shd = sub.add_parser(
        "eu-shadow-report",
        help="Generate 48-hour zero-motion L0 OBSERVE shadow-trial report for BetrSichV & EU CE pre-audit",
    )
    _add_doc_export_args(p_shd, "Output directory (default: <dir>/.robot-gate/shadow_report)", "Report language (en, de, fr)")
    p_shd.set_defaults(func=_cmd_eu_shadow_report)

    p_di = sub.add_parser(
        "digital-instructions",
        help="Generate EU Machinery Regulation Art. 10(7) downloadable/printable digital boundary instructions (EN/DE/FR)",
    )
    _add_doc_export_args(p_di, "Output directory (default: <dir>/.robot-gate/digital_instructions)", "Instructions language (en, de, fr)")
    p_di.set_defaults(func=_cmd_digital_instructions)

    p_interop = sub.add_parser(
        "interop",
        help="Envelope 0.3 multi-robot delegation, spatial zone leases, and offline causal-chain verification",
    )
    interop_sub = p_interop.add_subparsers(dest="interop_cmd", required=True)

    p_is = interop_sub.add_parser(
        "status",
        help="Query live :8785/v1/interop/status (or offline local summary) for zone leases, trusted peers & receipts",
    )
    p_is.add_argument("--dir", default=".", help="Workspace directory for offline local fallback")
    p_is.add_argument(
        "--url",
        default=f"http://127.0.0.1:{DEFAULT_CONSOLE_PORT}",
        help=f"Local Cell Console base URL (default: http://127.0.0.1:{DEFAULT_CONSOLE_PORT})",
    )
    p_is.add_argument("--json", action="store_true", help="Output structured JSON")
    p_is.set_defaults(func=_cmd_interop_status)

    p_ia = interop_sub.add_parser(
        "add-peer",
        help="Add or update a validated peer in `.robot-gate/trusted_peers.json` for zero-wrapper pairing",
    )
    p_ia.add_argument("--dir", default=".", help="Target robot-gate workspace directory (default: .)")
    p_ia.add_argument("--peer-id", required=True, help="Peer robot identifier (e.g. ur5e_leader)")
    p_ia.add_argument("--pubkey-file", default=None, help="Path to the peer's public key file (JSON key file, or legacy Ed25519 PEM)")
    p_ia.add_argument("--pubkey-pem", default=None, help="Inline peer public key (JSON key text, or legacy Ed25519 PEM)")
    p_ia.add_argument(
        "--role",
        choices=list(VALID_PEER_ROLES),
        default="leader",
        help="Peer role (leader, follower, or peer; default: leader)",
    )
    p_ia.add_argument(
        "--key-id",
        default="",
        help="Optional key_id to enforce on incoming IntentProposals (empty accepts any key_id signed by this pubkey)",
    )
    p_ia.add_argument(
        "--scopes",
        nargs="+",
        default=None,
        help="Allowed action scopes (space- or comma-separated; defaults to bounded robot-gate actions)",
    )
    p_ia.add_argument(
        "--max-trust-level",
        default="L2_SUPERVISED_CHAIN",
        help="Maximum trust level for delegated actions (default: L2_SUPERVISED_CHAIN)",
    )
    p_ia.add_argument("--revoked", action="store_true", help="Mark peer as revoked (fail-closed DENY)")
    p_ia.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ia.set_defaults(func=_cmd_interop_add_peer)

    p_iv = interop_sub.add_parser(
        "verify-chain",
        help="Offline signature verification (ML-DSA-65 + Ed25519) of cross-robot IntentProposal -> CausalReceipt custody chain",
    )
    p_iv.add_argument("--proposals", required=True, help="Path to JSON file containing leader IntentProposal(s)")
    p_iv.add_argument("--receipts", required=True, help="Path to JSON file containing follower CausalReceipt(s)")
    p_iv.add_argument("--keys", required=True, help="Path to JSON file mapping robot_id -> public key (JSON key or PEM)")
    p_iv.add_argument("--json", action="store_true", help="Output structured JSON")
    p_iv.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_iv.set_defaults(func=_cmd_interop_verify_chain)

    p_sensors = sub.add_parser(
        "sensors",
        help="Envelope 0.3 Universal Dual-Projection Sensor Fabric status and ROBOT.md stanza generator",
    )
    sensors_sub = p_sensors.add_subparsers(dest="sensors_cmd", required=True)

    p_ss = sensors_sub.add_parser(
        "status",
        help="Inspect registered sensors, hard_gate vs advisory status, evaluate_hard_gates(), and AI context size",
    )
    p_ss.add_argument("--dir", default=".", help="Workspace directory for offline local fallback")
    p_ss.add_argument(
        "--url",
        default=f"http://127.0.0.1:{DEFAULT_CONSOLE_PORT}",
        help=f"Local Cell Console base URL (default: http://127.0.0.1:{DEFAULT_CONSOLE_PORT})",
    )
    p_ss.add_argument(
        "--max-bytes",
        type=int,
        default=4096,
        help="Bounded AI context max byte budget (default: 4096)",
    )
    p_ss.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ss.set_defaults(func=_cmd_sensors_status)

    p_sp = sensors_sub.add_parser(
        "propose",
        help="Emit ready-to-sign ROBOT.md sensors: YAML stanza with EU 2023/1230 Art. 3(16) re-sign reminder",
    )
    p_sp.add_argument("--id", required=True, help="Unique sensor_id (e.g. front_lidar_0)")
    p_sp.add_argument(
        "--modality",
        required=True,
        choices=list(VALID_MODALITIES),
        help="Sensor modality adapter",
    )
    p_sp.add_argument(
        "--criticality",
        choices=list(VALID_CRITICALITIES),
        default=None,
        help="Gate criticality (default: advisory for vision_audio, hard_gate otherwise)",
    )
    p_sp.add_argument("--ttl-ms", type=int, default=500, help="Freshness TTL in milliseconds (default: 500)")
    p_sp.add_argument("--frame", default="base_link", help="TF / coordinate frame_id (default: base_link)")
    p_sp.add_argument("--transport", default="ros2_topic", help="Sensor transport label (default: ros2_topic)")
    p_sp.add_argument("--calibration-sha256", default="", help="Optional calibration artifact SHA-256")
    p_sp.add_argument("--json", action="store_true", help="Output structured JSON")
    p_sp.set_defaults(func=_cmd_sensors_propose)

    p_reg = sub.add_parser(
        "registry",
        help="Offline-first Physical-AI Hazard & Boundary Signature Registry (list, check, export-anon)",
    )
    reg_sub = p_reg.add_subparsers(dest="registry_cmd", required=True)

    p_rl = reg_sub.add_parser(
        "list",
        help="List bundled offline hazard advisories (+ optional .robot-gate/hazard_registry.json overlay)",
    )
    p_rl.add_argument("--embodiment", default=None, help="Filter advisories applicable to an embodiment (e.g. so_arm101, ur5e)")
    p_rl.add_argument("--dir", default=".", help="Workspace directory for optional local overlay lookup (default: .)")
    p_rl.add_argument("--json", action="store_true", help="Output structured JSON")
    p_rl.set_defaults(func=_cmd_registry_list)

    p_rc = reg_sub.add_parser(
        "check",
        help="Audit a workspace's ROBOT.md and .robot-gate/ state against applicable hazard advisories",
    )
    p_rc.add_argument("--dir", default=".", help="Target robot-gate workspace directory (default: .)")
    p_rc.add_argument("--embodiment", default=None, help="Override embodiment name declared in ROBOT.md")
    p_rc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_rc.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Exit 1 if any critical hazard advisory is EXPOSED (CI gate)",
    )
    p_rc.set_defaults(func=_cmd_registry_check)

    p_re = reg_sub.add_parser(
        "export-anon",
        help="Strip all customer PII/IP/paths/coordinates and export an anonymized graft.hazard_advisory_draft/0.1",
    )
    p_re.add_argument("--deny-code", default=None, help="Deny/reason code (e.g. ERR_SPINDLE_INTERLOCK, NON_FINITE_COMMAND)")
    p_re.add_argument("--embodiment", default=None, help="Robot embodiment family (e.g. ur5e, so_arm101)")
    p_re.add_argument("--modality", default=None, help="Optional sensor/runtime modality override")
    p_re.add_argument("--severity", default=None, help="Optional severity override (critical|high|medium|low)")
    p_re.add_argument("--input", default=None, help="Optional local raw incident JSON file to scrub")
    p_re.add_argument("--out", default=None, help="Optional output file path for anonymized draft JSON")
    p_re.add_argument("--json", action="store_true", help="Output structured JSON")
    p_re.set_defaults(func=_cmd_registry_export_anon)

    p_rs = reg_sub.add_parser(
        "sync",
        help="Opt-in sync of signed hazard advisories from a remote registry URL into .robot-gate/hazard_registry.json",
    )
    p_rs.add_argument(
        "--url",
        default="https://graftrobotics.ai/api/hazards",
        help="Remote signed hazard registry URL (default: https://graftrobotics.ai/api/hazards)",
    )
    p_rs.add_argument("--dir", default=".", help="Target robot-gate workspace directory (default: .)")
    p_rs.add_argument("--out", default=None, help="Optional explicit overlay output path")
    p_rs.add_argument("--key", default=None, help="Optional public key (JSON key file or PEM) to verify signed advisories")
    p_rs.add_argument("--json", action="store_true", help="Output structured JSON")
    p_rs.set_defaults(func=_cmd_registry_sync)

    p_rsub = reg_sub.add_parser(
        "submit-anon",
        help="Opt-in submission of a scrubbed zero-PII graft.hazard_advisory_draft/0.1 JSON file",
    )
    p_rsub.add_argument("--input", required=True, help="Path to scrubbed anonymized hazard draft JSON file")
    p_rsub.add_argument(
        "--url",
        default="https://graftrobotics.ai/api/hazards/drafts",
        help="Remote hazard draft intake URL (default: https://graftrobotics.ai/api/hazards/drafts)",
    )
    p_rsub.add_argument("--json", action="store_true", help="Output structured JSON")
    p_rsub.set_defaults(func=_cmd_registry_submit_anon)

    p_pp = sub.add_parser("passport", help="Offline-verify a signed cell passport or 10-year Annex IV lineage chain")
    pp_sub = p_pp.add_subparsers(dest="passport_cmd", required=True)
    p_pv = pp_sub.add_parser("verify", help="Check a passport's hash, safety boundary, lineage fields and signature (ML-DSA-65 + Ed25519)")
    p_pv.add_argument("passport", help="Path to GRAFT_CELL_PASSPORT.json")
    p_pv.add_argument("--key", default=None, help="Signer's public key: PEM file, JWK JSON or keyring JSON. Without it, --check-log takes the key from the signer directory; with neither, the result is FAIL.")
    p_pv.add_argument("--json", action="store_true", help="Output structured JSON")
    p_pv.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_pv.add_argument("--check-log", action="store_true", help="Also look the passport up in the public log (sends only its hash)")
    p_pv.add_argument("--api", default=PASSPORT_LOG_API, help=argparse.SUPPRESS)
    p_pv.add_argument("--signers-api", default=SIGNERS_API, help=argparse.SUPPRESS)
    p_pv.set_defaults(func=_cmd_passport_verify)

    p_pvc = pp_sub.add_parser(
        "verify-chain",
        help="Offline-verify a multi-revision 10-year EU 2023/1230 Annex IV passport lineage chain",
    )
    p_pvc.add_argument("--dir", default=".", help="Workspace directory containing .robot-gate/passport_lineage.json (default: .)")
    p_pvc.add_argument("--lineage-file", default=None, help="Explicit path to passport_lineage.json (overrides --dir)")
    p_pvc.add_argument("--key", default=None, help="Signer's public key: PEM file, JWK JSON or keyring JSON (defaults to workspace key if present)")
    p_pvc.add_argument("--check-log", action="store_true", help="Also verify each revision in the public passport log (sends only hashes)")
    p_pvc.add_argument("--api", default=PASSPORT_LOG_API, help=argparse.SUPPRESS)
    p_pvc.add_argument("--signers-api", default=SIGNERS_API, help=argparse.SUPPRESS)
    p_pvc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_pvc.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only (classical signature only) records; accept only pqc-hybrid-v1 (ML-DSA-65 + Ed25519)")
    p_pvc.set_defaults(func=_cmd_passport_verify_chain)

    p_sf = pp_sub.add_parser("signer-file", help="Make the RCAN rcan-keys.json you publish on your website so customers can find your key")
    p_sf.add_argument("--private-key", action="append", required=True, help="Your PRIVATE signing key (PEM); used only to sign the proof. Repeat for several keys.")
    p_sf.add_argument("--domain", required=True, help="Your website's domain, e.g. valleycobot.com")
    p_sf.add_argument("--org", default=None, help="Your company name as you want it shown")
    p_sf.add_argument("--out", default=None, help="Write to this file instead of printing")
    p_sf.add_argument("--valid-days", type=int, default=365, help="Days until the key expires, at most 365 (RCAN §8.6)")
    p_sf.set_defaults(func=_cmd_passport_signer_file)
    p_rd = pp_sub.add_parser("register-domain", help="Add your domain to the signer directory at graftrobotics.ai")
    p_rd.add_argument("domain", help="Domain that serves /.well-known/rcan-keys.json")
    p_rd.add_argument("--json", action="store_true", help="Output structured JSON")
    p_rd.add_argument("--signers-api", default=SIGNERS_API, help=argparse.SUPPRESS)
    p_rd.set_defaults(func=_cmd_passport_register_domain)
    p_up = pp_sub.add_parser("unpublish", help="Take down a passport you published at graftrobotics.ai/p/<hash>")
    p_up.add_argument("passport", help="Path to the GRAFT_CELL_PASSPORT.json you published")
    p_up.add_argument("--private-key", required=True, help="The PRIVATE key that signed it (PEM); used only to sign the request")
    p_up.add_argument("--passports-api", default=PASSPORTS_API, help=argparse.SUPPRESS)
    p_up.set_defaults(func=_cmd_passport_unpublish)
    p_pl = pp_sub.add_parser("log", help="Add a signed passport's hash to the public log at graftrobotics.ai")
    p_pl.add_argument("passport", help="Path to GRAFT_CELL_PASSPORT.json")
    p_pl.add_argument("--key", required=True, help="Signer's public key: PEM file, JWK JSON or keyring JSON")
    p_pl.add_argument("--out", default=None, help="Where to save the returned log entry (default: <passport>.log-entry.json)")
    _add_passport_lineage_args(
        p_pl,
        publish_help="Also publish the passport at graftrobotics.ai/p/<hash> so you can send a link (its contents become public)",
    )
    p_pl.add_argument("--json", action="store_true", help="Output structured JSON")
    p_pl.set_defaults(func=_cmd_passport_log)
    p_ph = pp_sub.add_parser("handover", help="Build the folder you give your customer: pack, passport, public key, log entry and a plain note")
    p_ph.add_argument("--pack", required=True, help="graft-compliance-pack.zip from `robot-gate compliance-pack`")
    p_ph.add_argument("--key", required=True, help="Your PUBLIC signing key (PEM, JWK or keyring JSON)")
    p_ph.add_argument("--out", default=None, help="Output folder (default: ./handover-<passport id>); a .zip of it is written alongside")
    p_ph.add_argument("--log", action="store_true", help="Also add the passport to the public log and include the entry")
    _add_passport_lineage_args(
        p_ph,
        publish_help="Also publish the passport at graftrobotics.ai/p/<hash> and put the link in the customer's note (its contents become public)",
    )
    p_ph.set_defaults(func=_cmd_passport_handover)

    p_md = sub.add_parser(
        "microduck",
        help="Discover, pair (L0_OBSERVE), health-check, stop, or import a Pollen Robotics MicroDuck via robotd or microduck-bridge (:7788)",
    )
    md_sub = p_md.add_subparsers(dest="microduck_cmd", required=True)

    p_mdp = md_sub.add_parser("probe", help="Read-only probe for local /run/robotd.sock or LAN microduck-bridge (:7788)")
    p_mdp.add_argument("--host", default=None, help="Specific hostname/IP to probe (default: 127.0.0.1, microduck.local, duckling.local)")
    p_mdp.add_argument("--port", type=int, default=7788, help="microduck-bridge TCP port (default: 7788)")
    p_mdp.add_argument("--socket", default="/run/robotd.sock", help="Local robotd Unix socket path")
    p_mdp.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mdp.set_defaults(func=_cmd_microduck_probe)

    p_mdpair = md_sub.add_parser("pair", help="Read-only L0_OBSERVE pairing against robotd or microduck-bridge (:7788) and scaffold signed cell")
    p_mdpair.add_argument("--dir", default=".", help="Target robot-gate workspace directory (default: .)")
    p_mdpair.add_argument("--transport", choices=["tcp", "unix"], default="tcp", help="Bridge transport (default: tcp)")
    p_mdpair.add_argument("--host", default=None, help="MicroDuck host/IP for TCP bridge (default: microduck.local)")
    p_mdpair.add_argument("--port", type=int, default=7788, help="microduck-bridge TCP port (default: 7788)")
    p_mdpair.add_argument("--socket", default=None, help="Local robotd Unix socket path (implies --transport unix when --host omitted)")
    p_mdpair.add_argument("--token", default=None, help="microduck-bridge token (or use --token-file / GRAFT_MICRODUCK_TOKEN)")
    p_mdpair.add_argument("--token-file", default=None, help="Path to microduck-bridge token file")
    p_mdpair.add_argument("--org", default="Graft Robotics", help="Organization name recorded in ROBOT.md")
    p_mdpair.add_argument("--kid", default="cell-ed25519-1", help="Ed25519 key ID")
    p_mdpair.add_argument("--timeout", type=float, default=2.0, help="RPC timeout seconds (default: 2.0)")
    p_mdpair.add_argument("--force", action="store_true", help="Overwrite existing ROBOT.md if present")
    p_mdpair.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mdpair.set_defaults(func=_cmd_microduck_pair)

    p_mdh = md_sub.add_parser("health", help="Read-only robot.health check against a paired MicroDuck")
    _add_microduck_conn_override_args(p_mdh)
    p_mdh.set_defaults(func=_cmd_microduck_health)

    p_mds = md_sub.add_parser("stop", help="Send software STOP (zeroed robot.move + robot.stop) to a paired MicroDuck (0 PL/SIL)")
    _add_microduck_conn_override_args(p_mds)
    p_mds.set_defaults(func=_cmd_microduck_stop)

    p_mdi = md_sub.add_parser("import-castor", help="Import an OpenCastor `castor duck` ROBOT.md into an Ed25519-signed Graft cell")
    p_mdi.add_argument("--from", dest="source", required=True, help="Path to OpenCastor duck.ROBOT.md (e.g. ~/.config/opencastor/duck.ROBOT.md)")
    p_mdi.add_argument("--dir", default=".", help="Target robot-gate workspace directory")
    p_mdi.add_argument("--token-file", default=None, help="Optional microduck-bridge token file path")
    p_mdi.add_argument("--org", default="Graft Robotics", help="Organization name")
    p_mdi.add_argument("--kid", default="cell-ed25519-1", help="Ed25519 key ID")
    p_mdi.add_argument("--force", action="store_true", help="Overwrite existing ROBOT.md if present")
    p_mdi.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mdi.set_defaults(func=_cmd_microduck_import_castor)

    p_mdt = md_sub.add_parser(
        "thermal",
        help="Read live Qwiic MLX90640/AMG8833 thermal telemetry from robot-gate (:8785) or /run/thermald.sock (0 PL/SIL)",
    )
    p_mdt.add_argument("--source", choices=["auto", "gate", "socket"], default="auto", help="Read source (default: auto)")
    p_mdt.add_argument("--gate-url", default="http://127.0.0.1:8785", help="Local robot-gate HTTP URL (default: http://127.0.0.1:8785)")
    p_mdt.add_argument("--socket", default="/run/thermald.sock", help="Local thermald Unix socket path (default: /run/thermald.sock)")
    p_mdt.add_argument("--include-grid", action="store_true", help="Include raw 24x32/8x8 temperature grid in JSON output")
    p_mdt.add_argument("--watch", action="store_true", help="Continuously poll live thermal frames until Ctrl+C")
    p_mdt.add_argument("--interval", type=float, default=0.5, help="Poll interval seconds for --watch (default: 0.5)")
    p_mdt.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mdt.set_defaults(func=_cmd_microduck_thermal)

    # --- Tier-1 Signed Cell Swap Memory (`robot-gate memory`) ---
    p_mem = sub.add_parser(
        "memory",
        help="Signed Tier-1 Cell Swap Memory (graft.cell_memory/0.1, pqc-hybrid-v1, <10 ms recall; 0 PL/SIL)",
    )
    mem_sub = p_mem.add_subparsers(dest="memory_cmd", required=True)

    p_ms = mem_sub.add_parser("status", help="Show active Cell Swap Memory pack, adapters, and cascade stats")
    p_ms.add_argument("--dir", default=".", help="Workspace directory")
    p_ms.add_argument("--verify", action="store_true", help="Also verify pqc-hybrid-v1 signature")
    p_ms.add_argument("--pubkey", default=None, help="Optional public key path")
    p_ms.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ms.set_defaults(func=_cmd_memory_status)

    p_mi = mem_sub.add_parser("init", help="Initialize and pqc-hybrid-v1 sign a Cell Swap Memory pack")
    p_mi.add_argument("--dir", default=".", help="Workspace directory")
    p_mi.add_argument("--pack-id", default="default", help="Memory pack identifier (default: default)")
    p_mi.add_argument("--cell-id", default=None, help="Cell identifier override")
    p_mi.add_argument("--preset", default=None, help="Robot preset identifier override")
    p_mi.add_argument("--key", default=None, help="Optional pqc-hybrid-v1 private key path")
    p_mi.add_argument("--force", action="store_true", help="Overwrite existing active pack")
    p_mi.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mi.set_defaults(func=_cmd_memory_init)

    p_mr = mem_sub.add_parser("remember", help="Ratchet or store an object/hazard entry in signed Cell Swap Memory")
    p_mr.add_argument("--dir", default=".", help="Workspace directory")
    p_mr.add_argument("--label", required=True, help="Human-readable label for the object or hazard")
    p_mr.add_argument("--id", dest="entry_id", default=None, help="Optional stable entry ID")
    p_mr.add_argument("--role", default="object", help="Entry role (object, target, hazard, fixture, tool)")
    p_mr.add_argument(
        "--policy",
        choices=["allow", "escalate_l1", "veto_hazard"],
        default="allow",
        help="Monotonic safety policy tag (default: allow)",
    )
    p_mr.add_argument("--tag", dest="tags", action="append", default=[], help="Hazard tag (repeatable)")
    p_mr.add_argument("--size-mm", default=None, help="Object bounding size as L,W,H in mm (e.g. 60,40,35)")
    p_mr.add_argument("--xyz", default=None, help="Approximate workspace coordinates as X,Y,Z in meters")
    p_mr.add_argument("--gripper-pct", type=float, default=35.0, help="Grasp prior gripper opening pct (0..100)")
    p_mr.add_argument("--expected-load-pct", type=float, default=22.0, help="Expected STS3215 grasp load pct")
    p_mr.add_argument("--source-tier", default="T2", help="Provenance source tier (T0, T1, T2, T3, operator)")
    p_mr.add_argument("--confidence", type=float, default=0.90, help="Confidence score 0..1")
    p_mr.add_argument("--pack-id", default=None, help="Optional named pack instead of active pack")
    p_mr.add_argument("--key", default=None, help="Optional pqc-hybrid-v1 private key path")
    p_mr.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mr.set_defaults(func=_cmd_memory_remember)

    p_mrc = mem_sub.add_parser("recall", help="Fast Tier-1 similarity recall (cosine + size_mm + STS3215 load)")
    p_mrc.add_argument("--dir", default=".", help="Workspace directory")
    p_mrc.add_argument("--id", dest="query_id", default=None, help="Optional exact entry ID")
    p_mrc.add_argument("--label", default="", help="Query label or description")
    p_mrc.add_argument("--role", default="", help="Optional query role")
    p_mrc.add_argument("--size-mm", default=None, help="Observed size as L,W,H in mm")
    p_mrc.add_argument("--xyz", default=None, help="Observed position as X,Y,Z in meters")
    p_mrc.add_argument("--load-pct", type=float, default=None, help="Observed STS3215 servo load pct")
    p_mrc.add_argument("--threshold", type=float, default=None, help="Override T1 confidence threshold")
    p_mrc.add_argument("--top-k", type=int, default=3, help="Number of candidates to return")
    p_mrc.add_argument("--pack-id", default=None, help="Optional named pack instead of active pack")
    p_mrc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mrc.set_defaults(func=_cmd_memory_recall)

    p_msw = mem_sub.add_parser("swap", help="Atomically swap the active Cell Swap Memory pack (verifies signature)")
    p_msw.add_argument("pack_id", help="Target pack_id under .robot-gate/memory/packs/")
    p_msw.add_argument("--dir", default=".", help="Workspace directory")
    p_msw.add_argument("--create", action="store_true", help="Create and sign the pack if it does not exist yet")
    p_msw.add_argument("--key", default=None, help="Optional signing key path (used with --create)")
    p_msw.add_argument("--pubkey", default=None, help="Optional public key path for verification")
    p_msw.add_argument("--require-pq", action="store_true", help="Require pqc-hybrid-v1 signature")
    p_msw.add_argument("--json", action="store_true", help="Output structured JSON")
    p_msw.set_defaults(func=_cmd_memory_swap)

    p_ml = mem_sub.add_parser("list", help="List all swappable .graftmem.json packs in the workspace")
    p_ml.add_argument("--dir", default=".", help="Workspace directory")
    p_ml.add_argument("--pubkey", default=None, help="Optional public key path")
    p_ml.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ml.set_defaults(func=_cmd_memory_list)

    p_mv = mem_sub.add_parser("verify", help="Offline-verify graft.cell_memory/0.1 pack_sha256, pqc-hybrid-v1 signature, and adapters")
    p_mv.add_argument("--dir", default=".", help="Workspace directory")
    p_mv.add_argument("--file", dest="memory_file", default=None, help="Explicit .graftmem.json file path")
    p_mv.add_argument("--pack-id", default=None, help="Named pack under .robot-gate/memory/packs/")
    p_mv.add_argument("--pubkey", default=None, help="Optional public key path")
    p_mv.add_argument("--require-pq", action="store_true", help="Reject Ed25519-only signatures")
    p_mv.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mv.set_defaults(func=_cmd_memory_verify)

    p_me = mem_sub.add_parser("export-dataset", help="Export signed memory + audit/bench records to consolidation JSONL")
    p_me.add_argument("--dir", default=".", help="Workspace directory")
    p_me.add_argument("--out", default=None, help="Output JSONL file path")
    p_me.add_argument("--no-audit", action="store_true", help="Exclude .robot-gate/audit_log.jsonl events")
    p_me.add_argument("--no-bench", action="store_true", help="Exclude bench-record.json")
    p_me.add_argument("--json", action="store_true", help="Output structured JSON")
    p_me.set_defaults(func=_cmd_memory_export)

    p_mb = mem_sub.add_parser("benchmark", help="Run local CPU latency benchmark for T1 embedder, recall, and micro-head")
    p_mb.add_argument("--dir", default=".", help="Workspace directory")
    p_mb.add_argument("--entries", type=int, default=50, help="Synthetic pack entry count if active pack is empty")
    p_mb.add_argument("--iterations", type=int, default=200, help="Benchmark iterations per stage")
    p_mb.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mb.set_defaults(func=_cmd_memory_benchmark)

    # --- Adjustable Weights & Local VLM Adapters (`robot-gate model`) ---
    p_mod = sub.add_parser(
        "model",
        help="Manage SHA-256 pinned LoRA / ONNX micro-head adapters, local VLM specs, and Colab consolidation (0 PL/SIL)",
    )
    mod_sub = p_mod.add_subparsers(dest="model_cmd", required=True)

    p_mods = mod_sub.add_parser("status", help="Show registered adjustable weights, active adapters, and T2 VLM config")
    p_mods.add_argument("--dir", default=".", help="Workspace directory")
    p_mods.add_argument("--verify", action="store_true", help="Also verify pack signature and local adapter SHA-256 digests")
    p_mods.add_argument("--json", action="store_true", help="Output structured JSON")
    p_mods.set_defaults(func=_cmd_model_status)

    p_modr = mod_sub.add_parser("register", help="Pin a LoRA / ONNX micro-head / embedder / micro-VLA adapter with SHA-256")
    p_modr.add_argument("--dir", default=".", help="Workspace directory")
    p_modr.add_argument("--id", dest="adapter_id", required=True, help="Unique adapter ID")
    p_modr.add_argument(
        "--kind",
        choices=["lora_vlm", "onnx_grasp_head", "onnx_embedder", "micro_vla", "jepa_world_model", "jepa_360_encoder"],
        required=True,
        help="Adapter kind",
    )
    p_modr.add_argument("--base-model", default="gemma4:e2b", help="Base model name (default: gemma4:e2b)")
    p_modr.add_argument(
        "--backend",
        choices=["ollama", "vllm", "llama_cpp", "onnxruntime", "jepa_sidecar"],
        required=True,
        help="Serving backend",
    )
    p_modr.add_argument("--ref", dest="path_or_ref", required=True, help="Local file path or model tag reference")
    p_modr.add_argument("--sha256", default=None, help="Optional 64-hex SHA-256 digest (auto-computed for local files)")
    p_modr.add_argument("--size-mb", type=float, default=None, help="Optional weight size in MB")
    p_modr.add_argument("--activate", action="store_true", help="Activate this adapter immediately")
    p_modr.add_argument("--key", default=None, help="Optional pqc-hybrid-v1 private key path")
    p_modr.add_argument("--json", action="store_true", help="Output structured JSON")
    p_modr.set_defaults(func=_cmd_model_register)

    p_moda = mod_sub.add_parser("activate", help="Activate or deactivate a registered adapter (verifies SHA-256 first)")
    p_moda.add_argument("adapter_id", help="Registered adapter ID")
    p_moda.add_argument("--dir", default=".", help="Workspace directory")
    p_moda.add_argument("--deactivate", action="store_true", help="Deactivate instead of activate")
    p_moda.add_argument("--key", default=None, help="Optional pqc-hybrid-v1 private key path")
    p_moda.add_argument("--json", action="store_true", help="Output structured JSON")
    p_moda.set_defaults(func=_cmd_model_activate)

    p_modv = mod_sub.add_parser("verify", help="Offline-verify pack signature and SHA-256 digests of all pinned adapters")
    p_modv.add_argument("--dir", default=".", help="Workspace directory")
    p_modv.add_argument("--pubkey", default=None, help="Optional public key path")
    p_modv.add_argument("--require-pq", action="store_true", help="Require pqc-hybrid-v1 signature")
    p_modv.add_argument("--json", action="store_true", help="Output structured JSON")
    p_modv.set_defaults(func=_cmd_model_verify)

    p_modp = mod_sub.add_parser("pull-spec", help="Print offline loopback serving & pull commands for Ollama, vLLM, llama.cpp, or ONNX")
    p_modp.add_argument(
        "--backend",
        choices=["ollama", "vllm", "llama_cpp", "onnxruntime"],
        default="ollama",
        help="Target local inference backend (default: ollama)",
    )
    p_modp.add_argument("--model", default="gemma4:e2b", help="Base model identifier")
    p_modp.add_argument("--adapter", default=None, help="Optional LoRA adapter ID or path")
    p_modp.add_argument("--json", action="store_true", help="Output structured JSON")
    p_modp.set_defaults(func=_cmd_model_pull_spec)

    p_modc = mod_sub.add_parser("consolidate", help="Export training dataset and print turnkey Google Colab CLI consolidation command")
    p_modc.add_argument("--dir", default=".", help="Workspace directory")
    p_modc.add_argument("--gpu", choices=["L4", "A100", "H100", "G4"], default="G4", help="Colab GPU tier (default: G4)")
    p_modc.add_argument(
        "--mode",
        choices=["vlm-lora", "micro-head", "smolvla", "all"],
        default="all",
        help="Consolidation training mode (default: all)",
    )
    p_modc.add_argument("--out", default=None, help="Optional exported JSONL path")
    p_modc.add_argument("--json", action="store_true", help="Output structured JSON")
    p_modc.set_defaults(func=_cmd_model_consolidate)

    return parser


def _cmd_microduck_probe(args: argparse.Namespace) -> int:
    from .microduck_bridge_client import (
        DEFAULT_BRIDGE_PORT,
        DEFAULT_DISCOVERY_HOSTS,
        DEFAULT_ROBOTD_SOCKET,
        probe_microduck_endpoints,
    )

    hosts = (args.host,) if args.host else DEFAULT_DISCOVERY_HOSTS
    found = probe_microduck_endpoints(
        hosts=hosts,
        port=int(args.port or DEFAULT_BRIDGE_PORT),
        socket_path=str(args.socket or DEFAULT_ROBOTD_SOCKET),
    )
    if args.json:
        print(json.dumps({"ok": True, "endpoints": found, "software_pl_sil_credit": 0}, indent=2))
        return 0
    if not found:
        print("No local robotd Unix socket or LAN microduck-bridge (:7788) found.")
        print("On the MicroDuck, run: python3 -m castor.microduck_bridge --port 7788")
        return 0
    for ep in found:
        status = "REACHABLE" if ep.get("reachable") else "PRESENT (unreachable)"
        print(f"  [{status}] {ep['label']} (transport={ep['transport']})")
    return 0


def _scaffold_microduck_workspace(root: Path, args: argparse.Namespace) -> int:
    import contextlib
    import io

    init_ns = argparse.Namespace(
        dir=str(root),
        preset="microduck",
        org=args.org,
        kid=args.kid,
        sign=True,
        force=bool(args.force),
        with_gateway=False,
        with_robot_md=False,
        with_rcan=False,
        rrf_url=None,
        with_hal=False,
    )
    if args.json:
        with contextlib.redirect_stdout(io.StringIO()):
            return _cmd_init(init_ns)
    return _cmd_init(init_ns)


def _resolve_microduck_conn(args: argparse.Namespace) -> tuple[str, str, int, str, str | None]:
    from .microduck_bridge_client import (
        DEFAULT_BRIDGE_PORT,
        DEFAULT_ROBOTD_SOCKET,
        load_pairing_metadata,
        resolve_token,
    )

    root = Path(args.dir).resolve()
    meta = load_pairing_metadata(root) or {}
    transport = str(args.transport or meta.get("transport") or ("unix" if args.socket else "tcp"))
    host = str(args.host or meta.get("host") or "microduck.local")
    port = int(args.port or meta.get("port") or DEFAULT_BRIDGE_PORT)
    sock_path = str(args.socket or meta.get("socket_path") or DEFAULT_ROBOTD_SOCKET)
    token = resolve_token(args.token, args.token_file or meta.get("token_file")) if transport == "tcp" else None
    return transport, host, port, sock_path, token


def _cmd_microduck_pair(args: argparse.Namespace) -> int:
    from .microduck_bridge_client import (
        DEFAULT_BRIDGE_PORT,
        DEFAULT_ROBOTD_SOCKET,
        MicroDuckBridgeClient,
        MicroDuckBridgeError,
        resolve_token,
        save_pairing_metadata,
    )

    root = Path(args.dir).resolve()
    transport = "unix" if args.socket and not args.host else str(args.transport or "tcp")
    host = str(args.host or "microduck.local")
    port = int(args.port or DEFAULT_BRIDGE_PORT)
    sock_path = str(args.socket or DEFAULT_ROBOTD_SOCKET)
    token = resolve_token(args.token, args.token_file) if transport == "tcp" else None

    try:
        with MicroDuckBridgeClient(
            transport=transport,
            host=host,
            port=port,
            socket_path=sock_path,
            token=token,
            timeout_s=float(args.timeout),
        ) as cli:
            greeting = cli.greeting
            health = cli.health()
    except MicroDuckBridgeError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: MicroDuck pairing failed (fail-closed): {exc}", file=sys.stderr)
        return 1

    if not (root / "ROBOT.md").is_file() or args.force:
        rc = _scaffold_microduck_workspace(root, args)
        if rc != 0:
            return rc

    pair_path = save_pairing_metadata(
        root,
        transport=transport,
        host=host if transport == "tcp" else None,
        port=port,
        socket_path=sock_path,
        token_file=args.token_file,
        greeting=greeting,
        health=health,
    )

    result = {
        "ok": True,
        "workspace": str(root),
        "pairing_file": str(pair_path),
        "transport": transport,
        "host": host if transport == "tcp" else None,
        "port": port if transport == "tcp" else None,
        "socket_path": sock_path if transport == "unix" else None,
        "trust_tier": "L0_OBSERVE",
        "greeting": greeting,
        "health": health,
        "software_pl_sil_credit": 0,
        "replaces_iso_13850_estop": False,
    }
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    batt = (health or {}).get("battery") or {}
    loop_hz = (health or {}).get("loop_hz")
    print(f"PAIRED MicroDuck ({transport}: {sock_path if transport == 'unix' else f'{host}:{port}'})")
    print(f"  Workspace : {root} (Trust: L0_OBSERVE, 0% motion)")
    print(f"  Health    : ok={(health or {}).get('ok')} | loop={loop_hz} Hz | battery={batt.get('volts')} V ({batt.get('percent')}%)")
    print(f"  Pairing   : {pair_path} (no raw token stored)")
    print("  Boundary  : 0 PL/SIL software credit; pair with a hardwired power cutoff / ISO 13850 E-stop.")
    return 0


def _cmd_microduck_health(args: argparse.Namespace) -> int:
    from .microduck_bridge_client import MicroDuckBridgeClient, MicroDuckBridgeError

    transport, host, port, sock_path, token = _resolve_microduck_conn(args)
    try:
        with MicroDuckBridgeClient(
            transport=transport, host=host, port=port, socket_path=sock_path, token=token, timeout_s=float(args.timeout)
        ) as cli:
            health = cli.health()
            greeting = cli.greeting
    except MicroDuckBridgeError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: MicroDuck health check failed: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"ok": True, "greeting": greeting, "health": health, "software_pl_sil_credit": 0}, indent=2))
        return 0
    print(f"MicroDuck health ({transport}): {json.dumps(health)}")
    return 0


def _cmd_microduck_stop(args: argparse.Namespace) -> int:
    from .microduck_bridge_client import MicroDuckBridgeClient, MicroDuckBridgeError

    transport, host, port, sock_path, token = _resolve_microduck_conn(args)
    try:
        with MicroDuckBridgeClient(
            transport=transport, host=host, port=port, socket_path=sock_path, token=token, timeout_s=float(args.timeout)
        ) as cli:
            ack = cli.stop()
    except MicroDuckBridgeError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: MicroDuck stop failed: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"ok": True, "ack": ack, "software_pl_sil_credit": 0, "replaces_iso_13850_estop": False}, indent=2))
        return 0
    print(f"MicroDuck software STOP sent (zeroed robot.move + robot.stop): {ack}")
    print("Note: software stop carries 0 PL/SIL credit and never replaces a hardwired power cutoff / ISO 13850 E-stop.")
    return 0


def _cmd_microduck_import_castor(args: argparse.Namespace) -> int:
    from .manifest import _parse_yaml_body, _strip_sig_footer
    from .microduck_bridge_client import DEFAULT_BRIDGE_PORT, DEFAULT_ROBOTD_SOCKET, save_pairing_metadata

    src = Path(args.source).expanduser().resolve()
    if not src.is_file():
        print(f"error: OpenCastor manifest not found: {src}", file=sys.stderr)
        return 2
    load_manifest(src)  # Validate that source parses as a valid MicroDuck/ROBOT.md manifest
    raw_body, _, _ = _strip_sig_footer(src.read_text(encoding="utf-8"))
    raw_md = _parse_yaml_body(raw_body)
    md_block = raw_md.get("microduck") if isinstance(raw_md.get("microduck"), dict) else {}
    transport = str(md_block.get("transport") or "tcp").lower()
    if transport not in ("tcp", "unix"):
        transport = "tcp"
    host = str(md_block.get("host") or "microduck.local")
    port = int(md_block.get("port") or DEFAULT_BRIDGE_PORT)
    sock_path = str(md_block.get("socket") or DEFAULT_ROBOTD_SOCKET)

    root = Path(args.dir).resolve()
    rc = _scaffold_microduck_workspace(root, args)
    if rc != 0:
        return rc
    pair_path = save_pairing_metadata(
        root,
        transport=transport,
        host=host if transport == "tcp" else None,
        port=port,
        socket_path=sock_path,
        token_file=args.token_file,
        greeting={"imported_from": str(src)},
        health=None,
    )
    if args.json:
        print(json.dumps({"ok": True, "workspace": str(root), "imported_from": str(src), "pairing_file": str(pair_path)}, indent=2))
        return 0
    print(f"Imported OpenCastor MicroDuck manifest ({src}) into Ed25519-signed Graft cell: {root}")
    print(f"  Pairing: {pair_path} (transport={transport}, endpoint={sock_path if transport == 'unix' else f'{host}:{port}'})")
    print("  Next   : robot-gate microduck health --dir " + str(root))
    return 0


def _read_microduck_thermal_once(args: argparse.Namespace) -> dict[str, Any]:
    import urllib.request
    from .microduck_thermal import ThermalSocketClient, ThermalSocketError

    src = str(getattr(args, "source", "auto") or "auto")
    sock_path = str(getattr(args, "socket", "/run/thermald.sock") or "/run/thermald.sock")
    gate_url = str(getattr(args, "gate_url", "http://127.0.0.1:8785") or "http://127.0.0.1:8785").rstrip("/")
    include_grid = bool(getattr(args, "include_grid", False))

    if src in ("auto", "socket") and Path(sock_path).exists():
        try:
            with ThermalSocketClient(sock_path, timeout_s=2.0) as client:
                frame = client.latest(include_grid=include_grid)
                return {"ok": True, "transport": "unix", "endpoint": sock_path, **frame}
        except ThermalSocketError as exc:
            if src == "socket":
                raise RuntimeError(str(exc)) from exc

    if src in ("auto", "gate"):
        url = f"{gate_url}/v1/microduck/thermal?include_grid={'true' if include_grid else 'false'}"
        req = urllib.request.Request(url, method="GET")
        tok = (os.environ.get("GRAFT_API_TOKEN") or "").strip()
        if tok:
            req.add_header("Authorization", f"Bearer {tok}")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict):
            return {"transport": "http", "endpoint": url, **data}
    raise RuntimeError(f"No live MicroDuck thermal stream reachable via {sock_path} or {gate_url}/v1/microduck/thermal")


def _cmd_microduck_thermal(args: argparse.Namespace) -> int:
    interval = max(0.1, float(getattr(args, "interval", 0.5) or 0.5))
    try:
        while True:
            snap = _read_microduck_thermal_once(args)
            if args.json:
                print(json.dumps(snap, indent=None if args.watch else 2))
            else:
                sensor = snap.get("sensor") or "mlx90640_qwiic_110deg"
                connected = bool(snap.get("connected"))
                trust = bool(snap.get("trustworthy"))
                max_c = snap.get("max_temp_c")
                min_c = snap.get("min_temp_c")
                mean_c = snap.get("mean_temp_c")
                az = snap.get("hotspot_az_deg")
                el = snap.get("hotspot_el_deg")
                dist = snap.get("fused_hotspot_dist_m")
                alerts = []
                if snap.get("hot_spot_detected"):
                    alerts.append("HOTSPOT")
                if snap.get("cold_leak_detected"):
                    alerts.append("COLD_LEAK")
                if snap.get("human_presence_detected"):
                    alerts.append("HUMAN_HEAT")
                alert_str = ",".join(alerts) if alerts else ("UNTRUSTWORTHY" if not trust else "NOMINAL")
                temp_str = (
                    f"max={max_c:.1f}C min={min_c:.1f}C mean={mean_c:.1f}C"
                    if isinstance(max_c, (int, float)) and isinstance(min_c, (int, float)) and isinstance(mean_c, (int, float))
                    else "no-frame"
                )
                dist_str = f" dist={dist:.2f}m" if isinstance(dist, (int, float)) else ""
                bear_str = f" az={az:+.1f}deg el={el:+.1f}deg" if isinstance(az, (int, float)) and isinstance(el, (int, float)) else ""
                print(
                    f"[{sensor}] connected={connected} trustworthy={trust} seq={snap.get('seq', 0)} "
                    f"{temp_str}{bear_str}{dist_str} [{alert_str}] (0 PL/SIL)"
                )
            if not args.watch:
                return 0
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"MicroDuck thermal read failed: {exc}", file=sys.stderr)
        return 1


def _parse_csv_vec3(raw: str | None, flag_name: str) -> list[float] | None:
    if raw is None or not str(raw).strip():
        return None
    parts = [p.strip() for p in str(raw).split(",")]
    if len(parts) != 3:
        raise ValueError(f"{flag_name} must be 3 comma-separated numbers (got {raw!r})")
    return [float(p) for p in parts]


def _cmd_memory_status(args: argparse.Namespace) -> int:
    from .cell_memory import get_active_memory_summary

    root = Path(args.dir).resolve()
    summary = get_active_memory_summary(
        root,
        verify=bool(args.verify),
        public_key_path=args.pubkey,
    )
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    if not summary.get("present"):
        print(f"No active Cell Swap Memory pack in {root}.")
        print(f"Run: robot-gate memory init --dir {root}")
        return 0
    print(f"Cell Swap Memory ({summary.get('schema')}): pack={summary.get('pack_id')}")
    print(f"  pack_sha256 : {summary.get('pack_sha256')}")
    print(f"  entries     : {summary.get('entry_count')} | adapters: {summary.get('adapter_count')}")
    if summary.get("active_adapter_id"):
        print(f"  active_adpt : {summary['active_adapter_id']} (sha256:{str(summary.get('active_adapter_sha256') or '')[:12]})")
    if summary.get("signature_valid") is not None:
        print(f"  signature   : {'VALID' if summary['signature_valid'] else 'INVALID'} ({summary.get('signature_profile')})")
    print("  Boundary    : 0 PL/SIL software memory only; never replaces hardwired ISO 13850 E-stop or ROBOT.md bounds.")
    return 0


def _cmd_memory_init(args: argparse.Namespace) -> int:
    from .cell_memory import init_cell_memory

    root = Path(args.dir).resolve()
    try:
        doc = init_cell_memory(
            root,
            pack_id=args.pack_id,
            cell_id=args.cell_id,
            preset_id=args.preset,
            private_key_path=args.key,
            overwrite=bool(args.force),
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"ok": True, "pack_id": doc["pack_id"], "pack_sha256": doc["pack_sha256"], "schema": doc["schema"]}, indent=2))
        return 0
    print(f"Initialized signed Cell Swap Memory pack '{doc['pack_id']}' ({doc['schema']})")
    print(f"  pack_sha256 : {doc['pack_sha256']}")
    print(f"  signature   : {doc['signature']['alg']} (pq_kid={doc['signature']['pq_kid']})")
    print("  Boundary    : 0 PL/SIL software perception memory; never replaces ISO 13850 E-stops.")
    return 0


def _cmd_memory_remember(args: argparse.Namespace) -> int:
    from .cell_memory import remember_entry

    root = Path(args.dir).resolve()
    try:
        size_mm = _parse_csv_vec3(args.size_mm, "--size-mm")
        xyz_m = _parse_csv_vec3(args.xyz, "--xyz")
        res = remember_entry(
            root,
            label=args.label,
            entry_id=args.entry_id,
            role=args.role,
            policy=args.policy,
            hazard_tags=args.tags or (),
            size_mm=size_mm,
            xyz_m=xyz_m,
            grasp_prior={
                "gripper_pct": args.gripper_pct,
                "expected_load_pct": args.expected_load_pct,
            },
            source_tier=args.source_tier,
            confidence=args.confidence,
            private_key_path=args.key,
            pack_id=args.pack_id,
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    ent = res["entry"]
    print(f"Remembered '{ent['label']}' (id={ent['id']}, policy={ent['policy']}) in pack '{res['pack_id']}'")
    print(f"  pack_sha256 : {res['pack_sha256']} ({res['entry_count']} entries)")
    return 0


def _cmd_memory_recall(args: argparse.Namespace) -> int:
    from .cell_memory import recall_entry

    root = Path(args.dir).resolve()
    try:
        size_mm = _parse_csv_vec3(args.size_mm, "--size-mm")
        xyz_m = _parse_csv_vec3(args.xyz, "--xyz")
        res = recall_entry(
            root,
            query_id=args.query_id,
            query_label=args.label,
            query_role=args.role,
            size_mm=size_mm,
            xyz_m=xyz_m,
            servo_load_pct=args.load_pct,
            threshold=args.threshold,
            top_k=args.top_k,
            pack_id=args.pack_id,
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    verdict = "HIT (T1_MEMORY)" if res["hit"] else "MISS (T1_MISS)"
    print(f"Cell Memory Recall: {verdict} | conf={res['confidence']:.3f} (thr={res['threshold']:.2f}) | {res['latency_ms']:.3f} ms")
    if res["matched_entry"]:
        me = res["matched_entry"]
        print(f"  matched : {me['id']} '{me['label']}' | policy={me['policy']} | tags={me.get('hazard_tags', [])}")
    return 0


def _cmd_memory_swap(args: argparse.Namespace) -> int:
    from .cell_memory import swap_memory_pack

    root = Path(args.dir).resolve()
    try:
        res = swap_memory_pack(
            root,
            args.pack_id,
            create_if_missing=bool(args.create),
            private_key_path=args.key,
            public_key_path=args.pubkey,
            require_pq=bool(args.require_pq),
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    action = "Created and activated" if res["created"] else "Swapped active"
    print(f"{action} Cell Swap Memory pack '{res['pack_id']}' (pack_sha256={res['pack_sha256'][:16]}..., {res['entry_count']} entries)")
    return 0


def _cmd_memory_list(args: argparse.Namespace) -> int:
    from .cell_memory import list_memory_packs

    root = Path(args.dir).resolve()
    res = list_memory_packs(root, public_key_path=args.pubkey)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    if not res["packs"]:
        print(f"No memory packs found in {root / '.robot-gate/memory/packs'}.")
        return 0
    for p in res["packs"]:
        mark = "*" if p["active"] else " "
        sig_txt = "OK" if p["signature_valid"] else "INVALID"
        print(f"  {mark} {p['pack_id']:<20} entries={p['entry_count']:<4} adapters={p['adapter_count']:<3} sig={sig_txt}")
    return 0


def _cmd_memory_verify(args: argparse.Namespace) -> int:
    from .cell_memory import verify_cell_memory

    target = Path(args.memory_file).expanduser().resolve() if args.memory_file else Path(args.dir).resolve()
    res = verify_cell_memory(
        target,
        public_key_path=args.pubkey,
        pack_id=args.pack_id,
        require_pq=bool(args.require_pq),
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1
    if res["valid"]:
        print(
            f"Cell Swap Memory VALID: pack={res['pack_id']} ({res['profile_label']}) | "
            f"pack_sha256={str(res['pack_sha256'])[:16]}... | {res['entry_count']} entries, {res['adapter_count']} adapters"
        )
        return 0
    print(f"Cell Swap Memory INVALID: {'; '.join(res['errors'])}", file=sys.stderr)
    return 1


def _cmd_memory_export(args: argparse.Namespace) -> int:
    from .cell_memory import export_training_jsonl

    root = Path(args.dir).resolve()
    try:
        res = export_training_jsonl(
            root,
            out_path=args.out,
            include_audit_log=not bool(args.no_audit),
            include_bench_record=not bool(args.no_bench),
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"Exported {res['record_count']} consolidation record(s) -> {res['output_path']}")
    print(f"  sha256 : {res['sha256']}")
    print(f"  Colab  : {res['colab_command']}")
    return 0


def _cmd_memory_benchmark(args: argparse.Namespace) -> int:
    from .cell_memory import (
        CELL_MEMORY_SCHEMA,
        compute_deterministic_embedding,
        evaluate_micro_head,
        load_cell_memory,
        recall_entry,
    )

    root = Path(args.dir).resolve()
    iters = max(10, int(args.iterations))
    try:
        doc = load_cell_memory(root)
    except FileNotFoundError:
        doc = {"schema": CELL_MEMORY_SCHEMA, "pack_id": "synthetic_bench", "entries": [], "cascade_policy": {"t1_confidence_threshold": 0.82}}

    entries = list(doc.get("entries") or [])
    if not entries:
        n_ent = max(5, int(args.entries))
        for i in range(n_ent):
            lbl = f"bench_part_{i:03d}_blue_bracket" if i == 0 else f"bench_part_{i:03d}"
            sz = [40.0 + (i % 7) * 5.0, 30.0, 20.0]
            entries.append(
                {
                    "id": f"part_{i:03d}",
                    "label": lbl,
                    "role": "target",
                    "policy": "allow",
                    "hazard_tags": [],
                    "size_mm": sz,
                    "visual_embedding": compute_deterministic_embedding(label=lbl, role="target", size_mm=sz),
                    "grasp_prior": {"dx_m": 0.0, "dy_m": 0.0, "dz_m": 0.002, "yaw_deg": 0.0, "gripper_pct": 38.0, "expected_load_pct": 24.0, "success_count": 5, "failure_count": 0},
                }
            )
        doc = {**doc, "entries": entries}

    target_entry = entries[0]
    emb_times: list[float] = []
    recall_times: list[float] = []
    mh_times: list[float] = []

    for _ in range(iters):
        t0 = time.perf_counter()
        vec = compute_deterministic_embedding(
            label=str(target_entry.get("label", "bench_part_000")),
            role=str(target_entry.get("role", "target")),
            size_mm=target_entry.get("size_mm"),
        )
        emb_times.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        rec = recall_entry(
            doc=doc,
            query_label=str(target_entry.get("label", "bench_part_000")),
            query_embedding=vec,
            size_mm=target_entry.get("size_mm"),
            servo_load_pct=24.0,
        )
        recall_times.append((time.perf_counter() - t1) * 1000.0)

        t2 = time.perf_counter()
        evaluate_micro_head(
            visual_embedding=vec,
            size_mm=target_entry.get("size_mm"),
            servo_load_pct=24.0,
            grasp_prior=rec.get("grasp_prior"),
        )
        mh_times.append((time.perf_counter() - t2) * 1000.0)

    def _stats(vals: list[float]) -> dict[str, float]:
        s = sorted(vals)
        p50 = s[len(s) // 2]
        p95 = s[min(len(s) - 1, int(len(s) * 0.95))]
        return {
            "avg_ms": round(sum(s) / len(s), 4),
            "p50_ms": round(p50, 4),
            "p95_ms": round(p95, 4),
            "max_ms": round(s[-1], 4),
        }

    report = {
        "ok": True,
        "entry_count": len(entries),
        "iterations": iters,
        "embedder": _stats(emb_times),
        "t1_recall": _stats(recall_times),
        "t1_micro_head": _stats(mh_times),
        "safety_credit": "0_PL_SIL",
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"Tier-1 CPU Latency Benchmark ({len(entries)} entries, {iters} iters):")
    print(f"  embedder      : p50={report['embedder']['p50_ms']:.3f} ms | p95={report['embedder']['p95_ms']:.3f} ms")
    print(f"  t1_recall     : p50={report['t1_recall']['p50_ms']:.3f} ms | p95={report['t1_recall']['p95_ms']:.3f} ms")
    print(f"  t1_micro_head : p50={report['t1_micro_head']['p50_ms']:.3f} ms | p95={report['t1_micro_head']['p95_ms']:.3f} ms")
    return 0


def _cmd_model_status(args: argparse.Namespace) -> int:
    from .cell_memory import get_active_memory_summary, load_cell_memory

    root = Path(args.dir).resolve()
    summary = get_active_memory_summary(root, verify=bool(args.verify))
    adapters: list[dict[str, Any]] = []
    if summary.get("present"):
        try:
            adapters = list(load_cell_memory(root).get("adapters") or [])
        except Exception:
            adapters = []
    payload = {
        "ok": True,
        "pack_id": summary.get("pack_id"),
        "pack_sha256": summary.get("pack_sha256"),
        "signature_valid": summary.get("signature_valid"),
        "t2_local_vlm": (summary.get("cascade_policy") or {}).get("t2_local_vlm"),
        "adapters": adapters,
        "active_adapters": summary.get("active_adapters", []),
        "safety_credit": "0_PL_SIL",
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    t2 = payload["t2_local_vlm"] or {}
    print(f"Model & Adapter Status (pack={payload['pack_id'] or 'none'}, 0 PL/SIL):")
    print(f"  T2 local VLM : enabled={t2.get('enabled', False)} backend={t2.get('backend', 'ollama')} model={t2.get('model', 'gemma4:e2b')} adapter={t2.get('adapter')}")
    if not adapters:
        print("  Adapters     : none registered (use `robot-gate model register ...`)")
    else:
        for ad in adapters:
            mark = "ACTIVE" if ad.get("active") else "idle  "
            print(f"  [{mark}] {ad['id']} ({ad['kind']}, {ad['backend']}) sha256={str(ad.get('sha256', ''))[:12]} ref={ad.get('path_or_ref')}")
    return 0


def _cmd_model_register(args: argparse.Namespace) -> int:
    from .cell_memory import register_adapter

    root = Path(args.dir).resolve()
    try:
        res = register_adapter(
            root,
            adapter_id=args.adapter_id,
            kind=args.kind,
            base_model=args.base_model,
            backend=args.backend,
            path_or_ref=args.path_or_ref,
            sha256=args.sha256,
            size_mb=args.size_mb,
            active=bool(args.activate),
            private_key_path=args.key,
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    ad = res["adapter"]
    print(f"Registered adapter '{ad['id']}' ({ad['kind']}, {ad['backend']}, active={ad['active']})")
    print(f"  sha256 : {ad['sha256']}")
    return 0


def _cmd_model_activate(args: argparse.Namespace) -> int:
    from .cell_memory import activate_adapter

    root = Path(args.dir).resolve()
    try:
        res = activate_adapter(
            root,
            args.adapter_id,
            active=not bool(args.deactivate),
            private_key_path=args.key,
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    state = "Activated" if res["active"] else "Deactivated"
    print(f"{state} adapter '{args.adapter_id}' (pack_sha256={res['pack_sha256'][:16]}...)")
    return 0


def _cmd_model_verify(args: argparse.Namespace) -> int:
    from .cell_memory import verify_cell_memory

    root = Path(args.dir).resolve()
    res = verify_cell_memory(
        root,
        public_key_path=args.pubkey,
        require_pq=bool(args.require_pq),
        check_adapters=True,
    )
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1
    if res["valid"]:
        print(f"Model & Adapter verification VALID: {res['adapter_count']} adapter(s), pack={res['pack_id']} ({res['profile_label']})")
        return 0
    print(f"Model & Adapter verification FAILED: {'; '.join(res['errors'])}", file=sys.stderr)
    return 1


def _cmd_model_pull_spec(args: argparse.Namespace) -> int:
    backend = str(args.backend)
    model = str(args.model)
    adapter = args.adapter
    if backend == "ollama":
        endpoint = "http://127.0.0.1:11434"
        commands = [f"ollama pull {model}"]
        if adapter:
            commands.append(f"ollama create {adapter} -f .robot-gate/memory/adapters/Modelfile.{adapter}")
    elif backend == "vllm":
        endpoint = "http://127.0.0.1:8000/v1"
        lora_flag = f" --enable-lora --lora-modules {adapter}=.robot-gate/memory/adapters/{adapter}" if adapter else ""
        commands = [f"vllm serve {model} --host 127.0.0.1 --port 8000{lora_flag}"]
    elif backend == "llama_cpp":
        endpoint = "http://127.0.0.1:8081/v1"
        lora_flag = f" --lora .robot-gate/memory/adapters/{adapter}.gguf" if adapter else ""
        commands = [f"llama-server -m {model} --host 127.0.0.1 --port 8081{lora_flag}"]
    else:
        endpoint = "local://onnxruntime"
        commands = ['uv tool install "robot-gate[memory]"']

    spec = {
        "ok": True,
        "backend": backend,
        "model": model,
        "adapter": adapter,
        "loopback_endpoint": endpoint,
        "commands": commands,
        "network_calls_made": 0,
        "safety_credit": "0_PL_SIL",
        "safety_notice": "Local models and adapters carry 0 PL/SIL credit and never replace ISO 13850 hardware stops.",
    }
    if args.json:
        print(json.dumps(spec, indent=2))
        return 0
    print(f"Local Model Pull/Serve Spec ({backend}, loopback={endpoint}, 0 PL/SIL):")
    for cmd in commands:
        print(f"  {cmd}")
    return 0


def _cmd_model_consolidate(args: argparse.Namespace) -> int:
    from .cell_memory import active_memory_path, export_training_jsonl

    root = Path(args.dir).resolve()
    exported: dict[str, Any] | None = None
    if active_memory_path(root).is_file():
        exported = export_training_jsonl(root, out_path=args.out)
        dataset_path = exported["output_path"]
    else:
        dataset_path = str(Path(args.out).resolve()) if args.out else str(root / ".robot-gate/memory/consolidation.jsonl")

    colab_cmd = f"./trainer/colab_consolidate.sh --gpu {args.gpu} --mode {args.mode} --dataset {dataset_path}"
    payload = {
        "ok": True,
        "gpu": args.gpu,
        "mode": args.mode,
        "dataset_path": dataset_path,
        "exported": exported,
        "colab_command": colab_cmd,
        "next_steps": [
            colab_cmd,
            f"robot-gate model register --dir {root} --id <adapter_id> --kind lora_vlm --backend vllm --ref <adapter_path> --activate",
            f"robot-gate model verify --dir {root}",
        ],
        "safety_credit": "0_PL_SIL",
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"Sleep-Time Consolidation Plan (GPU={args.gpu}, mode={args.mode}, 0 PL/SIL):")
    if exported:
        print(f"  Exported : {exported['record_count']} records -> {dataset_path} (sha256={exported['sha256'][:16]}...)")
    else:
        print(f"  Dataset  : {dataset_path} (initialize cell memory first for real workspace records)")
    print(f"  Run      : {colab_cmd}")
    return 0


def _cmd_handover(args: argparse.Namespace) -> int:
    from .handover_wizard import (
        HandoverError,
        format_handover_summary,
        run_handover_wizard,
        verify_handover_bundle,
    )

    if getattr(args, "verify", None):
        res = verify_handover_bundle(
            Path(args.verify).expanduser().resolve(),
            require_pq=bool(getattr(args, "require_pq", False)),
        )
        if args.json:
            print(json.dumps(res.to_dict(), indent=2))
        elif res.valid:
            print(
                f"[VERIFIED] handover bundle intact ({res.files_verified} file(s), "
                f"{res.change_records_verified} change record(s), 0 private keys): {res.target}"
            )
        else:
            print(f"[FAILED] handover bundle verification failed ({res.target}):", file=sys.stderr)
            for err in res.errors:
                print(f"  - {err}", file=sys.stderr)
        return 0 if res.valid else 1

    handover_root = Path(args.dir).expanduser().resolve()
    scaffolds = not (handover_root / "ROBOT.md").exists() and not (handover_root / "gate.yaml").exists()
    refusal = _check_refusal_now(handover_root) or (_serving_refusal(handover_root) if scaffolds else None)
    if refusal is not None:
        return _say_check_refused(refusal, as_json=bool(args.json))
    try:
        result = run_handover_wizard(
            workspace_dir=args.dir,
            preset=args.preset,
            organization=args.org,
            integrator=args.integrator,
            engineer=args.engineer,
            commissioned_date=args.commissioned,
            partner_id=args.partner_id,
            rrn=args.rrn,
            kid=args.kid,
            risk_assessment_ref=args.risk_assessment_ref,
            hardware_boundary_path=args.boundary,
            lang=args.lang,
            out=args.out,
            require_pq=bool(getattr(args, "require_pq", False)),
            force=bool(getattr(args, "force", False)),
        )
    except HandoverError as exc:
        from .gate import CODE_GATE_ALREADY_SERVING

        if exc.details.get("code") == CODE_GATE_ALREADY_SERVING:
            return _say_check_refused((CODE_GATE_ALREADY_SERVING, str(exc)), as_json=bool(args.json))
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc), "details": exc.details}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return int(exc.exit_code)
    except (CheckBusy, CheckLockUnavailable) as exc:
        return _say_check_refused(_check_refusal(exc, handover_root), as_json=bool(args.json))

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(format_handover_summary(result))
    return 0


#: What a person sees who types only ``robot-gate``: the few commands to start with, not all of them.
START_LINES = """robot-gate checks robot moves against the signed limits of a cell. Software only (0 PL/SIL).
  robot-gate status    what this cell is doing, and the one next step
  robot-gate hold      send a HOLD now
  robot-gate go-live   the steps to the first real move
  robot-gate setup     set up a new cell
  robot-gate --help    every command
"""


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    if not (sys.argv[1:] if argv is None else argv):
        sys.stderr.write(START_LINES)
        return 2
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        missing = Path(str(getattr(exc, "filename", "") or ""))
        if missing.name == "gate.yaml":
            folder = missing.parent
            print(f"error: {folder} is not set up for robot-gate yet (no gate.yaml).", file=sys.stderr)
            print(f"Run: robot-gate init --dir {folder}", file=sys.stderr)
            print("If the folder already has a ROBOT.md (for example from robot-md), init keeps it.", file=sys.stderr)
            return 2
        raise


def main_mcp(argv: list[str] | None = None) -> int:
    """Direct console entry point for `robot-gate-mcp` (zero-config MCP stdio server)."""
    extra = list(sys.argv[1:] if argv is None else argv)
    return main(["mcp", *extra])


if __name__ == "__main__":
    raise SystemExit(main())
