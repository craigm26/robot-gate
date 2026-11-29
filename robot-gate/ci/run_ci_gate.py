#!/usr/bin/env python3
"""Cloudflare-native CI Gate & local pre-commit runner for Graft Robotics.

Zero GitHub Actions policy: designed for Cloudflare Workers/Pages Builds
(`robot-gate/ci/cloudflare-build.sh`), local git pre-commit hooks
(`robot-gate install-hook`), and offline `systemd` verification jobs.

Runs the 4-stage deterministic `robot-gate` check (`--sim-only`), optionally
generates and offline-verifies the ISO 10218:2025 & EU (2023/1230) compliance
pack, writes optional Markdown (`--summary-out`) and JSON (`--json-out`)
reports, optionally pushes signed receipts to the Cloudflare D1 Hosted Fleet
Receipt Vault (`--push-vault`, strictly offline with zero network calls when
`GRAFT_VAULT_API_KEY` is unset), and exits `0` ONLY on clean PASS (`1` on any
failure).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Allow running directly from a source checkout without pre-installing `robot_gate`
_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from robot_gate import __version__
from robot_gate.compliance_pack import (
    CompliancePackResult,
    ComplianceVerifyResult,
    ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
    generate_compliance_pack,
    verify_compliance_pack,
)
from robot_gate.gate import GateConfig, GateReceipt, run_gate_check
from robot_gate.vault_client import VaultPushResult, push_receipt_to_vault


def _parse_bool(raw: str | bool | None, default: bool) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    val = str(raw).strip().lower()
    if val in {"1", "true", "yes", "y", "on"}:
        return True
    if val in {"0", "false", "no", "n", "off"}:
        return False
    return default


@dataclass
class CIGateResult:
    passed: bool
    workspace_dir: str
    embodiment: str = "unknown"
    fingerprint: str = ""
    signature_alg: str = ""
    stages: list[dict[str, Any]] = field(default_factory=list)
    compliance_generated: bool = False
    compliance_verified: bool | None = None
    compliance_status: str = ""
    compliance_score_pct: int | None = None
    compliance_zip: str = ""
    compliance_manifest_sha256: str = ""
    clauses: dict[str, dict[str, Any]] = field(default_factory=dict)
    vault_push_requested: bool = False
    vault_push_status: str = ""
    vault_offline: bool | None = None
    vault_receipt_id: str | None = None
    vault_retention_until: str | None = None
    vault_alerts_count: int = 0
    vault_error: str | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def render_markdown_summary(result: CIGateResult) -> str:
    """Render a clean Cloudflare CI Gate / local pre-commit Markdown report."""
    verdict_icon = "PASS" if result.passed else "FAIL"
    fp_short = result.fingerprint[:16] if result.fingerprint else "n/a"

    lines: list[str] = [
        f"## Graft Robotics — Cloudflare CI Gate Report: **{verdict_icon}**",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Verdict** | `{verdict_icon}` |",
        f"| **Embodiment** | `{result.embodiment}` |",
        f"| **Workspace Fingerprint** | `{fp_short}` (`{result.signature_alg or 'n/a'}`) |",
        f"| **Generator** | `robot-gate {__version__}` (`--sim-only`) |",
        "",
        "### 4-Stage Deterministic Pre-Flight Gate",
        "",
        "| Stage | Status | Summary |",
        "| :--- | :---: | :--- |",
    ]

    if result.stages:
        for st in result.stages:
            raw_status = str(st.get("status") or ("PASS" if st.get("passed") else "FAIL")).upper()
            st_label = "NOT_MEASURED (sim_only)" if raw_status == "NOT_MEASURED" else raw_status
            summary = str(st.get("summary", "")).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{st.get('name', 'unknown')}` | **{st_label}** | {summary} |")
    else:
        lines.append("| _none_ | **FAIL** | Gate did not execute stages |")

    stage_failures: list[str] = []
    for st in result.stages:
        for f in st.get("failures") or []:
            stage_failures.append(f"- `{st.get('name')}`: {f}")
    for err in result.errors:
        stage_failures.append(f"- `ci`: {err}")

    if stage_failures:
        lines.extend(["", "### Blocking Failures", ""])
        lines.extend(stage_failures)

    if result.compliance_generated:
        verify_str = (
            "PASS"
            if result.compliance_verified is True
            else ("FAIL" if result.compliance_verified is False else "SKIPPED")
        )
        lines.extend(
            [
                "",
                "### ISO 10218:2025 & EU (2023/1230) Compliance Dossier",
                "",
                "| Control / Artifact | Status / Digest |",
                "| :--- | :--- |",
                f"| **Overall Readiness** | `{result.compliance_status}` ({result.compliance_score_pct}%) |",
                f"| **Offline Bundle Verification** | **{verify_str}** (0 private keys bundled) |",
                f"| **RFC 8785 JCS Manifest SHA-256** | `{result.compliance_manifest_sha256}` |",
                f"| **Compliance ZIP** | `{Path(result.compliance_zip).name if result.compliance_zip else 'n/a'}` |",
            ]
        )
        for clause_key, clause_info in result.clauses.items():
            std = str(clause_info.get("standard", clause_key)).replace("|", "\\|")
            st = str(clause_info.get("status", "UNKNOWN"))
            lines.append(f"| **{std}** | `{st}` |")

    if result.vault_push_requested:
        lines.extend(
            [
                "",
                "### Cloudflare D1 Hosted Fleet Receipt Vault",
                "",
                "| Field | Value |",
                "| :--- | :--- |",
                f"| **Sync Status** | `{result.vault_push_status or 'unknown'}` |",
                f"| **Offline Mode (Zero Network Calls)** | `{bool(result.vault_offline)}` |",
            ]
        )
        if result.vault_receipt_id:
            lines.append(f"| **Vault Receipt ID** | `{result.vault_receipt_id}` |")
        if result.vault_retention_until:
            lines.append(f"| **5-Year EU Retention Until** | `{result.vault_retention_until}` |")
        if result.vault_alerts_count:
            lines.append(f"| **Drift Alerts Triggered** | `{result.vault_alerts_count}` |")
        if result.vault_error and not result.vault_offline:
            safe_err = result.vault_error.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| **Vault Error** | {safe_err} |")

    lines.extend(
        [
            "",
            f"> **Mandatory Hardware Safety Boundary:** {ISO_13850_HARDWARE_BOUNDARY_ATTESTATION}",
            "",
        ]
    )
    return "\n".join(lines)


def run_ci_gate(
    workspace_dir: Path | str,
    *,
    do_generate_compliance_pack: bool = True,
    compliance_output_dir: Path | str | None = None,
    do_verify_compliance_pack: bool = True,
    do_push_vault: bool = False,
    vault_url: str | None = None,
) -> CIGateResult:
    """Execute the 4-stage gate (`--sim-only`), optional compliance pack, and optional D1 Vault push."""
    root = Path(workspace_dir).resolve()
    result = CIGateResult(
        passed=False,
        workspace_dir=str(root),
        vault_push_requested=bool(do_push_vault),
    )

    if not root.is_dir():
        result.errors.append(f"Workspace directory not found: {root}")
        return result

    gate_yaml = root / "gate.yaml"
    try:
        cfg = GateConfig.load(gate_yaml) if gate_yaml.is_file() else GateConfig()
    except Exception as exc:
        result.errors.append(f"Failed to load gate.yaml: {exc}")
        return result

    receipt: GateReceipt | None = None
    try:
        receipt = run_gate_check(root, cfg, sim_only=True)
    except Exception as exc:
        result.errors.append(f"Gate check execution error: {exc}")
        return result

    result.embodiment = receipt.embodiment
    result.fingerprint = receipt.fingerprint
    result.signature_alg = receipt.signature_alg
    result.stages = [
        {
            "name": s.name,
            "status": s.status,
            "passed": s.passed,
            "summary": s.summary,
            "failures": list(s.failures),
        }
        for s in receipt.stages
    ]

    pack_ok = True
    compliance_manifest_path: Path | None = None
    if do_generate_compliance_pack:
        out_dir: Path | None = None
        if compliance_output_dir is not None and str(compliance_output_dir).strip():
            cand = Path(compliance_output_dir)
            out_dir = cand if cand.is_absolute() else (root / cand)
        try:
            pack_res: CompliancePackResult = generate_compliance_pack(root, output_dir=out_dir)
            compliance_manifest_path = pack_res.manifest_path
            result.compliance_generated = True
            result.compliance_status = pack_res.overall_status
            result.compliance_score_pct = pack_res.readiness_score_pct
            result.compliance_zip = str(pack_res.zip_path)
            result.compliance_manifest_sha256 = pack_res.manifest_sha256
            result.clauses = {
                k: {
                    "standard": v.get("standard"),
                    "status": v.get("status"),
                }
                for k, v in pack_res.manifest.get("clauses", {}).items()
            }
            if do_verify_compliance_pack:
                ver_res: ComplianceVerifyResult = verify_compliance_pack(pack_res.zip_path)
                result.compliance_verified = ver_res.valid
                if not ver_res.valid:
                    pack_ok = False
                    result.errors.extend(ver_res.errors)
        except Exception as exc:
            pack_ok = False
            result.errors.append(f"Compliance pack generation failed: {exc}")

    vault_ok = True
    if do_push_vault:
        vault_res: VaultPushResult = push_receipt_to_vault(
            root,
            compliance_manifest_path=compliance_manifest_path,
            vault_url=vault_url,
        )
        result.vault_push_status = vault_res.status
        result.vault_offline = vault_res.offline
        result.vault_receipt_id = vault_res.receipt_id
        result.vault_retention_until = vault_res.retention_until
        result.vault_alerts_count = len(vault_res.alerts)
        result.vault_error = vault_res.error
        # Strict Zero-Phone-Home: when GRAFT_VAULT_API_KEY is unset, stay 100% offline
        # without failing the CI gate. Only fail on explicit upload errors when configured.
        if not vault_res.ok and not vault_res.offline:
            vault_ok = False
            result.errors.append(f"Fleet Vault push failed: {vault_res.error or vault_res.status}")

    result.passed = bool(receipt.sim_only_passed and pack_ok and vault_ok and len(result.errors) == 0)
    return result


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run_ci_gate.py",
        description=(
            "Run 4-stage robot-gate pre-flight check (--sim-only), ISO 10218:2025 / EU 2023/1230 "
            "compliance packager, and optional Cloudflare D1 Fleet Vault push."
        ),
    )
    p.add_argument(
        "--workspace-dir",
        "--dir",
        dest="workspace_dir",
        default=os.environ.get("WORKSPACE_DIR", "."),
        help="Path to the robot-gate workspace directory (default: $WORKSPACE_DIR or '.')",
    )
    p.add_argument(
        "--generate-compliance-pack",
        dest="generate_compliance_pack",
        action=argparse.BooleanOptionalAction,
        default=_parse_bool(os.environ.get("GENERATE_COMPLIANCE_PACK"), True),
        help="Generate ISO 10218:2025 & EU 2023/1230 compliance pack (default: true)",
    )
    p.add_argument(
        "--compliance-output-dir",
        dest="compliance_output_dir",
        default=os.environ.get("COMPLIANCE_OUTPUT_DIR", ".robot-gate/compliance_pack"),
        help="Output directory for compliance pack artifacts",
    )
    p.add_argument(
        "--verify-compliance-pack",
        dest="verify_compliance_pack",
        action=argparse.BooleanOptionalAction,
        default=_parse_bool(os.environ.get("VERIFY_COMPLIANCE_PACK"), True),
        help="Offline-verify the generated compliance pack ZIP (default: true)",
    )
    p.add_argument(
        "--summary-out",
        dest="summary_out",
        default=os.environ.get("SUMMARY_OUT", ""),
        help="Optional path to write Markdown CI summary report",
    )
    p.add_argument(
        "--json-out",
        dest="json_out",
        default=os.environ.get("JSON_OUT", ""),
        help="Optional path to write machine-readable JSON CI report",
    )
    p.add_argument(
        "--push-vault",
        dest="push_vault",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "Push signed gate receipt into Cloudflare D1 Fleet Receipt Vault "
            "(POST /api/vault/receipts) when GRAFT_VAULT_API_KEY is configured; "
            "stays 100%% offline with zero network calls when unset"
        ),
    )
    p.add_argument(
        "--vault-url",
        dest="vault_url",
        default=None,
        help="Optional override for Fleet Receipt Vault URL (defaults to $GRAFT_VAULT_URL)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    result = run_ci_gate(
        args.workspace_dir,
        do_generate_compliance_pack=bool(args.generate_compliance_pack),
        compliance_output_dir=args.compliance_output_dir or None,
        do_verify_compliance_pack=bool(args.verify_compliance_pack),
        do_push_vault=bool(args.push_vault),
        vault_url=args.vault_url,
    )

    summary_md = render_markdown_summary(result)

    if args.summary_out:
        summary_path = Path(args.summary_out)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(summary_md + "\n", encoding="utf-8")

    if args.json_out:
        report_path = Path(args.json_out)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8")

    # Console log for Cloudflare Build / local pre-commit output
    status_word = "PASS" if result.passed else "FAIL"
    print(
        f"[robot-gate-ci] {status_word} | embodiment={result.embodiment} | "
        f"fp={result.fingerprint[:12] or 'n/a'}"
    )
    for st in result.stages:
        raw_status = str(st.get("status") or ("PASS" if st.get("passed") else "FAIL")).upper()
        mark = "NOT_MEASURED" if raw_status == "NOT_MEASURED" else raw_status
        print(f"  [{mark}] {st['name']}: {st['summary']}")
        for fail in st.get("failures") or []:
            print(f"         -> {fail}")
    if result.compliance_generated:
        print(
            f"[robot-gate-ci] compliance_pack={result.compliance_status} "
            f"({result.compliance_score_pct}%) | verified={result.compliance_verified} | "
            f"manifest_sha256={result.compliance_manifest_sha256[:16]}..."
        )
    if result.vault_push_requested:
        print(
            f"[robot-gate-ci] vault_push={result.vault_push_status} | "
            f"offline={result.vault_offline} | receipt_id={result.vault_receipt_id or 'n/a'}"
        )
    for err in result.errors:
        print(f"[robot-gate-ci] ERROR: {err}", file=sys.stderr)

    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
