"""Opt-in Hosted Fleet Receipt Vault & Drift Alerting client (stdlib only).

Strict Zero-Phone-Home Guarantee:
    When `GRAFT_VAULT_API_KEY` is unset (and no explicit `api_key` argument is
    provided), `push_receipt_to_vault()` and `fetch_vault_status()` immediately
    return an offline result and perform ZERO network calls.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_VAULT_URL = "https://graftrobotics.ai/api/vault/receipts"
DEFAULT_VAULT_CHANGES_URL = "https://graftrobotics.ai/api/vault/changes"
DEFAULT_COMPLIANCE_STANDARD = "ISO-10218:2025,EU-2023/1230"
MAX_VAULT_PAYLOAD_BYTES = 128 * 1024  # 128 KB server cap
_USER_AGENT = "robot-gate-vault-client/0.2"


@dataclass(frozen=True)
class VaultDriftAlert:
    id: str
    robot_id: str
    severity: str
    metric: str
    observed_value: float | None
    threshold_value: float | None
    message: str
    receipt_id: str = ""
    created_at: str = ""
    acknowledged_at: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultDriftAlert:
        return cls(
            id=str(data.get("id", "")),
            robot_id=str(data.get("robot_id", "")),
            severity=str(data.get("severity", "warning")),
            metric=str(data.get("metric", "")),
            observed_value=_to_optional_float(data.get("observed_value")),
            threshold_value=_to_optional_float(data.get("threshold_value")),
            message=str(data.get("message", "")),
            receipt_id=str(data.get("receipt_id", "")),
            created_at=str(data.get("created_at", "")),
            acknowledged_at=(
                str(data["acknowledged_at"]) if data.get("acknowledged_at") is not None else None
            ),
        )


@dataclass(frozen=True)
class VaultPushResult:
    ok: bool
    status: str  # "pushed" | "deduplicated" | "offline" | "error"
    offline: bool = False
    http_status: int | None = None
    receipt_id: str | None = None
    receipt_sha256: str | None = None
    retention_until: str | None = None
    alerts: tuple[VaultDriftAlert, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "offline": self.offline,
            "http_status": self.http_status,
            "receipt_id": self.receipt_id,
            "receipt_sha256": self.receipt_sha256,
            "retention_until": self.retention_until,
            "alerts": [asdict(a) for a in self.alerts],
            "error": self.error,
        }


@dataclass(frozen=True)
class VaultStatusResult:
    ok: bool
    status: str  # "ok" | "offline" | "error"
    offline: bool = False
    http_status: int | None = None
    org: dict[str, Any] = field(default_factory=dict)
    pagination: dict[str, Any] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)
    receipts: tuple[dict[str, Any], ...] = ()
    alerts: tuple[VaultDriftAlert, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "offline": self.offline,
            "http_status": self.http_status,
            "org": dict(self.org),
            "pagination": dict(self.pagination),
            "summary": dict(self.summary),
            "receipts": list(self.receipts),
            "alerts": [asdict(a) for a in self.alerts],
            "error": self.error,
        }


_TRUST_LEVEL_NAMES: dict[int, str] = {
    0: "L0_OBSERVE",
    1: "L1_ATOMIC_ASSIST",
    2: "L2_SUPERVISED_CHAIN",
    3: "L3_AUTONOMOUS_FROZEN",
}


def _normalize_trust_level(raw: Any) -> str:
    """Normalize integer/short/canonical trust level representations into `L0_OBSERVE`..`L3_AUTONOMOUS_FROZEN`."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        return _TRUST_LEVEL_NAMES.get(raw, "")
    s = str(raw).strip()
    if not s:
        return ""
    if s.isdigit():
        return _TRUST_LEVEL_NAMES.get(int(s), "")
    upper = s.upper()
    if len(upper) == 2 and upper[0] == "L" and upper[1].isdigit():
        return _TRUST_LEVEL_NAMES.get(int(upper[1]), s)
    return s


def _extract_trust_level_from_doc(trust_doc: dict[str, Any] | None, robot_id: str) -> str:
    """Extract the active trust level from `.robot-gate/trust_ladder.json` (nested `robots` map or flat fallback)."""
    if not isinstance(trust_doc, dict):
        return ""
    robots = trust_doc.get("robots")
    if isinstance(robots, dict) and robots:
        entry = robots.get(robot_id)
        if not isinstance(entry, dict) and robot_id:
            norm_target = robot_id.strip().lower().replace("-", "_")
            for rid, candidate in robots.items():
                if isinstance(candidate, dict) and str(rid).strip().lower().replace("-", "_") == norm_target:
                    entry = candidate
                    break
        if not isinstance(entry, dict) and len(robots) == 1:
            sole = next(iter(robots.values()))
            if isinstance(sole, dict):
                entry = sole
        if isinstance(entry, dict):
            for key in ("level_name", "level", "current_level", "trust_level"):
                norm = _normalize_trust_level(entry.get(key))
                if norm:
                    return norm
    for key in ("level_name", "level", "current_level", "trust_level"):
        norm = _normalize_trust_level(trust_doc.get(key))
        if norm:
            return norm
    return ""


def _to_optional_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _canonical_sha256_hex(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _resolve_api_key(explicit_api_key: str | None) -> str:
    raw = explicit_api_key if explicit_api_key is not None else os.environ.get("GRAFT_VAULT_API_KEY", "")
    return raw.strip()


def _resolve_vault_url(explicit_url: str | None) -> str:
    raw = explicit_url if explicit_url is not None else os.environ.get("GRAFT_VAULT_URL", DEFAULT_VAULT_URL)
    url = raw.strip() or DEFAULT_VAULT_URL
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Invalid GRAFT_VAULT_URL '{url}': must use http:// or https:// with a host.")
    return url


def _load_json_if_exists(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


def _first_existing_path(candidates: list[Path | None]) -> Path | None:
    for candidate in candidates:
        if candidate is not None and candidate.is_file():
            return candidate
    return None


def _extract_metrics_from_receipt(receipt: dict[str, Any]) -> tuple[float | None, float | None, float | None]:
    bus_voltage_v: float | None = None
    max_temp_c: float | None = None
    tcp_drift_mm: float | None = None

    stages = receipt.get("stages")
    if isinstance(stages, list):
        for stage in stages:
            if not isinstance(stage, dict):
                continue
            if stage.get("name") != "hardware_drift":
                continue
            metrics = stage.get("metrics")
            if isinstance(metrics, dict):
                bus_voltage_v = _to_optional_float(
                    metrics.get("min_voltage_v", metrics.get("bus_voltage_v"))
                )
                max_temp_c = _to_optional_float(metrics.get("max_temp_c"))
                tcp_drift_mm = _to_optional_float(metrics.get("tcp_drift_mm"))
                break

    if bus_voltage_v is None:
        bus_voltage_v = _to_optional_float(receipt.get("bus_voltage_v"))
    if max_temp_c is None:
        max_temp_c = _to_optional_float(receipt.get("max_temp_c"))
    if tcp_drift_mm is None:
        tcp_drift_mm = _to_optional_float(receipt.get("tcp_drift_mm"))
    return bus_voltage_v, max_temp_c, tcp_drift_mm


def _extract_metrics_from_hardware_profile(
    profile: dict[str, Any] | None,
) -> tuple[float | None, float | None]:
    if not profile:
        return None, None
    actuators = profile.get("actuators")
    if not isinstance(actuators, list) or not actuators:
        return None, None
    voltages: list[float] = []
    temps: list[float] = []
    for act in actuators:
        if not isinstance(act, dict):
            continue
        v = _to_optional_float(act.get("voltage_v"))
        t = _to_optional_float(act.get("temp_c"))
        if v is not None:
            voltages.append(v)
        if t is not None:
            temps.append(t)
    return (min(voltages) if voltages else None), (max(temps) if temps else None)


def build_vault_receipt_payload(
    receipt_or_workspace: Path | str | dict[str, Any],
    *,
    hardware_profile_path: Path | str | None = None,
    compliance_manifest_path: Path | str | None = None,
    robot_id: str | None = None,
    cell_name: str | None = None,
    trust_level: str | None = None,
    compliance_standard: str | None = None,
) -> dict[str, Any]:
    """Extract normalized receipt + telemetry + compliance metadata for Vault upload."""
    workspace_dir: Path | None = None
    if isinstance(receipt_or_workspace, dict):
        receipt_data = dict(receipt_or_workspace)
    else:
        target = Path(receipt_or_workspace)
        if target.is_dir():
            workspace_dir = target
            receipt_file = _first_existing_path(
                [
                    target / ".robot-gate" / "gate_receipt.json",
                    target / "gate_receipt.json",
                ]
            )
            if receipt_file is None:
                raise FileNotFoundError(
                    f"gate_receipt.json not found under workspace '{target}'."
                )
        else:
            receipt_file = target
            if not receipt_file.is_file():
                raise FileNotFoundError(f"Gate receipt file not found: '{receipt_file}'.")
            workspace_dir = (
                receipt_file.parent.parent
                if receipt_file.parent.name == ".robot-gate"
                else receipt_file.parent
            )
        loaded = json.loads(receipt_file.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Gate receipt '{receipt_file}' must contain a JSON object.")
        receipt_data = loaded

    if "passed" not in receipt_data or not isinstance(receipt_data["passed"], bool):
        raise ValueError("Gate receipt missing required boolean field 'passed'.")

    hw_path = Path(hardware_profile_path) if hardware_profile_path is not None else None
    if hw_path is None and workspace_dir is not None:
        hw_path = _first_existing_path(
            [
                workspace_dir / "hardware_profile.json",
                workspace_dir / ".robot-gate" / "hardware_profile.json",
            ]
        )
    hw_profile = _load_json_if_exists(hw_path)

    cm_path = Path(compliance_manifest_path) if compliance_manifest_path is not None else None
    if cm_path is None and workspace_dir is not None:
        cm_path = _first_existing_path(
            [
                workspace_dir / "compliance_manifest.json",
                workspace_dir / ".robot-gate" / "compliance_manifest.json",
            ]
        )
    compliance_manifest = _load_json_if_exists(cm_path)

    trust_doc: dict[str, Any] | None = None
    if workspace_dir is not None:
        trust_path = _first_existing_path(
            [
                workspace_dir / ".robot-gate" / "trust_ladder.json",
                workspace_dir / ".robot-gate" / "trust_state.json",
            ]
        )
        trust_doc = _load_json_if_exists(trust_path)

    bus_voltage_v, max_temp_c, tcp_drift_mm = _extract_metrics_from_receipt(receipt_data)
    hw_voltage_v, hw_temp_c = _extract_metrics_from_hardware_profile(hw_profile)
    if bus_voltage_v is None:
        bus_voltage_v = hw_voltage_v
    if max_temp_c is None:
        max_temp_c = hw_temp_c

    resolved_robot_id = (
        robot_id
        or str(receipt_data.get("robot_id") or "").strip()
        or str(receipt_data.get("embodiment") or "").strip()
        or (str(hw_profile.get("embodiment") or "").strip() if hw_profile else "")
        or "unknown-robot"
    )

    resolved_cell_name = (
        cell_name
        if cell_name is not None
        else str(
            (compliance_manifest or {}).get("cell_name")
            or receipt_data.get("cell_name")
            or ""
        ).strip()
    )

    resolved_trust_level = (
        _normalize_trust_level(trust_level)
        or _normalize_trust_level((compliance_manifest or {}).get("trust_level"))
        or _extract_trust_level_from_doc(trust_doc, resolved_robot_id)
        or _normalize_trust_level(receipt_data.get("trust_level"))
        or "L0_OBSERVE"
    )

    watched_files = receipt_data.get("watched_files")
    watched_manifest_hash = (
        str(watched_files.get("ROBOT.md", "")).strip()
        if isinstance(watched_files, dict)
        else ""
    )
    resolved_manifest_sha256 = (
        str((compliance_manifest or {}).get("canonical_sha256") or "").strip()
        or str((compliance_manifest or {}).get("manifest_sha256") or "").strip()
        or watched_manifest_hash
        or str(receipt_data.get("fingerprint") or "").strip()
    )

    resolved_standard = (
        compliance_standard
        or str((compliance_manifest or {}).get("compliance_standard") or "").strip()
        or DEFAULT_COMPLIANCE_STANDARD
    )

    receipt_sha256 = _canonical_sha256_hex(receipt_data)

    raw_bundle: dict[str, Any] = {"gate_receipt": receipt_data}
    if hw_profile is not None:
        raw_bundle["hardware_profile"] = {
            "embodiment": hw_profile.get("embodiment"),
            "source": hw_profile.get("source"),
            "captured_at": hw_profile.get("captured_at"),
            "actuator_count": len(hw_profile.get("actuators", []))
            if isinstance(hw_profile.get("actuators"), list)
            else 0,
        }
    if compliance_manifest is not None:
        raw_bundle["compliance_manifest_digest"] = (
            compliance_manifest.get("canonical_sha256")
            or compliance_manifest.get("manifest_sha256")
            or _canonical_sha256_hex(compliance_manifest)
        )

    return {
        "robot_id": resolved_robot_id,
        "cell_name": resolved_cell_name,
        "receipt_sha256": receipt_sha256,
        "manifest_sha256": resolved_manifest_sha256,
        "trust_level": resolved_trust_level,
        "passed": bool(receipt_data["passed"]),
        "bus_voltage_v": bus_voltage_v,
        "max_temp_c": max_temp_c,
        "tcp_drift_mm": tcp_drift_mm,
        "compliance_standard": resolved_standard,
        "raw_json": json.dumps(raw_bundle, sort_keys=True, separators=(",", ":")),
    }


def _extract_http_error_message(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read().decode("utf-8", errors="replace")
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and parsed.get("error"):
            return str(parsed["error"])
        if raw.strip():
            return raw.strip()[:300]
    except Exception:
        pass
    return f"HTTP {exc.code}: {exc.reason}"


def push_receipt_to_vault(
    receipt_or_workspace: Path | str | dict[str, Any],
    *,
    hardware_profile_path: Path | str | None = None,
    compliance_manifest_path: Path | str | None = None,
    robot_id: str | None = None,
    cell_name: str | None = None,
    trust_level: str | None = None,
    compliance_standard: str | None = None,
    api_key: str | None = None,
    vault_url: str | None = None,
    timeout_s: float = 10.0,
) -> VaultPushResult:
    """Push a signed gate receipt + telemetry metrics to the Hosted Fleet Vault.

    100% opt-in: if `GRAFT_VAULT_API_KEY` is unset and `api_key` is None/blank,
    returns an offline `VaultPushResult` and makes ZERO network calls.
    """
    resolved_key = _resolve_api_key(api_key)
    if not resolved_key:
        return VaultPushResult(
            ok=False,
            status="offline",
            offline=True,
            error="GRAFT_VAULT_API_KEY is not set; fleet vault sync is opt-in and disabled (zero network calls).",
        )

    try:
        target_url = _resolve_vault_url(vault_url)
        payload = build_vault_receipt_payload(
            receipt_or_workspace,
            hardware_profile_path=hardware_profile_path,
            compliance_manifest_path=compliance_manifest_path,
            robot_id=robot_id,
            cell_name=cell_name,
            trust_level=trust_level,
            compliance_standard=compliance_standard,
        )
    except Exception as exc:
        return VaultPushResult(ok=False, status="error", error=str(exc))

    body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body_bytes) > MAX_VAULT_PAYLOAD_BYTES:
        return VaultPushResult(
            ok=False,
            status="error",
            http_status=413,
            receipt_sha256=payload["receipt_sha256"],
            error=f"Vault payload ({len(body_bytes)} bytes) exceeds 128 KB limit ({MAX_VAULT_PAYLOAD_BYTES} bytes).",
        )

    req = urllib.request.Request(
        url=target_url,
        data=body_bytes,
        method="POST",
        headers={
            "Authorization": f"Bearer {resolved_key}",
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            http_status = int(getattr(resp, "status", 200))
            raw_resp = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return VaultPushResult(
            ok=False,
            status="error",
            http_status=int(exc.code),
            receipt_sha256=payload["receipt_sha256"],
            error=_extract_http_error_message(exc),
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return VaultPushResult(
            ok=False,
            status="error",
            receipt_sha256=payload["receipt_sha256"],
            error=f"Vault network error: {exc}",
        )

    try:
        parsed = json.loads(raw_resp)
    except json.JSONDecodeError as exc:
        return VaultPushResult(
            ok=False,
            status="error",
            http_status=http_status,
            receipt_sha256=payload["receipt_sha256"],
            error=f"Invalid JSON response from vault: {exc}",
        )

    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return VaultPushResult(
            ok=False,
            status="error",
            http_status=http_status,
            receipt_sha256=payload["receipt_sha256"],
            error=str(parsed.get("error", "Vault returned non-ok response."))
            if isinstance(parsed, dict)
            else "Vault returned unexpected response shape.",
        )

    raw_alerts = parsed.get("alerts")
    alerts = tuple(
        VaultDriftAlert.from_dict(item)
        for item in (raw_alerts if isinstance(raw_alerts, list) else [])
        if isinstance(item, dict)
    )
    dedup = bool(parsed.get("deduplicated", False))
    return VaultPushResult(
        ok=True,
        status="deduplicated" if dedup else "pushed",
        offline=False,
        http_status=http_status,
        receipt_id=str(parsed.get("id", "")) or None,
        receipt_sha256=payload["receipt_sha256"],
        retention_until=str(parsed.get("retention_until", "")) or None,
        alerts=alerts,
    )


def fetch_vault_status(
    *,
    api_key: str | None = None,
    vault_url: str | None = None,
    limit: int = 25,
    offset: int = 0,
    robot_id: str | None = None,
    include_acknowledged: bool = False,
    timeout_s: float = 10.0,
) -> VaultStatusResult:
    """Fetch org-scoped fleet compliance summary, recent receipts, and active drift alerts.

    100% opt-in: if `GRAFT_VAULT_API_KEY` is unset and `api_key` is None/blank,
    returns an offline `VaultStatusResult` and makes ZERO network calls.
    """
    resolved_key = _resolve_api_key(api_key)
    if not resolved_key:
        return VaultStatusResult(
            ok=False,
            status="offline",
            offline=True,
            error="GRAFT_VAULT_API_KEY is not set; fleet vault sync is opt-in and disabled (zero network calls).",
        )

    try:
        base_url = _resolve_vault_url(vault_url)
    except Exception as exc:
        return VaultStatusResult(ok=False, status="error", error=str(exc))

    params: dict[str, str] = {
        "limit": str(max(1, min(100, int(limit)))),
        "offset": str(max(0, int(offset))),
    }
    if robot_id and robot_id.strip():
        params["robot_id"] = robot_id.strip()
    if include_acknowledged:
        params["include_acknowledged"] = "true"

    parsed_url = urllib.parse.urlparse(base_url)
    existing_qs = urllib.parse.parse_qsl(parsed_url.query, keep_blank_values=False)
    merged_qs = urllib.parse.urlencode([*existing_qs, *params.items()])
    target_url = urllib.parse.urlunparse(parsed_url._replace(query=merged_qs))

    req = urllib.request.Request(
        url=target_url,
        method="GET",
        headers={
            "Authorization": f"Bearer {resolved_key}",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            http_status = int(getattr(resp, "status", 200))
            raw_resp = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return VaultStatusResult(
            ok=False,
            status="error",
            http_status=int(exc.code),
            error=_extract_http_error_message(exc),
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return VaultStatusResult(
            ok=False,
            status="error",
            error=f"Vault network error: {exc}",
        )

    try:
        parsed = json.loads(raw_resp)
    except json.JSONDecodeError as exc:
        return VaultStatusResult(
            ok=False,
            status="error",
            http_status=http_status,
            error=f"Invalid JSON response from vault: {exc}",
        )

    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return VaultStatusResult(
            ok=False,
            status="error",
            http_status=http_status,
            error=str(parsed.get("error", "Vault returned non-ok status."))
            if isinstance(parsed, dict)
            else "Vault returned unexpected response shape.",
        )

    raw_receipts = parsed.get("receipts")
    receipts = tuple(item for item in (raw_receipts if isinstance(raw_receipts, list) else []) if isinstance(item, dict))
    raw_alerts = parsed.get("alerts")
    alerts = tuple(
        VaultDriftAlert.from_dict(item)
        for item in (raw_alerts if isinstance(raw_alerts, list) else [])
        if isinstance(item, dict)
    )
    return VaultStatusResult(
        ok=True,
        status="ok",
        offline=False,
        http_status=http_status,
        org=dict(parsed.get("org", {})) if isinstance(parsed.get("org"), dict) else {},
        pagination=dict(parsed.get("pagination", {})) if isinstance(parsed.get("pagination"), dict) else {},
        summary=dict(parsed.get("summary", {})) if isinstance(parsed.get("summary"), dict) else {},
        receipts=receipts,
        alerts=alerts,
    )


@dataclass(frozen=True)
class VaultChangePushResult:
    ok: bool
    status: str  # "pushed" | "deduplicated" | "offline" | "error"
    offline: bool = False
    http_status: int | None = None
    change_id: str | None = None
    seq: int | None = None
    verdict: str | None = None
    record_sha256: str | None = None
    retention_until: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "offline": self.offline,
            "http_status": self.http_status,
            "change_id": self.change_id,
            "seq": self.seq,
            "verdict": self.verdict,
            "record_sha256": self.record_sha256,
            "retention_until": self.retention_until,
            "error": self.error,
        }


def _resolve_vault_changes_url(explicit_url: str | None) -> str:
    if explicit_url is not None and explicit_url.strip():
        raw = explicit_url.strip()
    elif os.environ.get("GRAFT_VAULT_CHANGES_URL", "").strip():
        raw = os.environ["GRAFT_VAULT_CHANGES_URL"].strip()
    elif os.environ.get("GRAFT_VAULT_URL", "").strip():
        base = os.environ["GRAFT_VAULT_URL"].strip()
        parsed = urllib.parse.urlparse(base)
        if parsed.path.rstrip("/").endswith("/receipts"):
            new_path = parsed.path.rstrip("/")[: -len("/receipts")] + "/changes"
            raw = urllib.parse.urlunparse(parsed._replace(path=new_path, query=""))
        else:
            raw = base
    else:
        raw = DEFAULT_VAULT_CHANGES_URL
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Invalid Vault changes URL '{raw}': must use http:// or https:// with a host.")
    return raw


def build_vault_change_payload(
    record_or_workspace: Path | str | dict[str, Any],
    *,
    seq: int | None = None,
    robot_id: str | None = None,
    cell_name: str | None = None,
) -> dict[str, Any]:
    """Normalize a signed `.robot-gate/changes/<seq>.json` record for `POST /api/vault/changes`."""
    from .bounded_bridge import canonical_json_bytes

    workspace_dir: Path | None = None
    if isinstance(record_or_workspace, dict):
        rec = dict(record_or_workspace)
    else:
        target = Path(record_or_workspace)
        if target.is_dir():
            workspace_dir = target
            changes_dir = target / ".robot-gate" / "changes"
            if not changes_dir.is_dir():
                raise FileNotFoundError(f"No change records directory found under '{target}'.")
            if seq is not None:
                rec_file = changes_dir / f"{int(seq)}.json"
                if not rec_file.is_file():
                    raise FileNotFoundError(f"Change record #{seq} not found: '{rec_file}'.")
            else:
                candidates = sorted(
                    (
                        p
                        for p in changes_dir.glob("*.json")
                        if not p.name.endswith(".state.json") and p.stem.isdigit()
                    ),
                    key=lambda p: int(p.stem),
                )
                if not candidates:
                    raise FileNotFoundError(f"No change records found in '{changes_dir}'.")
                rec_file = candidates[-1]
        else:
            rec_file = target
            if not rec_file.is_file():
                raise FileNotFoundError(f"Change record file not found: '{rec_file}'.")
            if rec_file.parent.name == "changes" and rec_file.parent.parent.name == ".robot-gate":
                workspace_dir = rec_file.parent.parent.parent
        loaded = json.loads(rec_file.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Change record '{rec_file}' must contain a JSON object.")
        rec = loaded

    if "seq" not in rec or "verdict" not in rec or "prev_record_sha256" not in rec:
        raise ValueError("Change record missing required fields ('seq', 'verdict', 'prev_record_sha256').")

    canonical_bytes = canonical_json_bytes(rec)
    rec_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    foreseen_obj = rec.get("foreseen") if isinstance(rec.get("foreseen"), dict) else {}
    foreseen_sha = rec.get("foreseen_changes_sha256") or foreseen_obj.get("sha256")

    dec = rec.get("decision") if isinstance(rec.get("decision"), dict) else None
    confirmed_by: str | None = None
    approver_id: str | None = None
    if dec is not None:
        approver_id = str(dec.get("approver_id") or dec.get("by") or "").strip() or None
        if str(rec.get("verdict")) == "confirmed":
            confirmed_by = str(dec.get("by") or "").strip() or None

    resolved_robot_id = (
        (robot_id or "").strip()
        or str(rec.get("embodiment") or "").strip()
        or str(rec.get("rrn") or "").strip()
        or "unknown-robot"
    )
    resolved_cell_name = (
        cell_name.strip()
        if isinstance(cell_name, str)
        else (workspace_dir.name if workspace_dir is not None else "")
    )

    return {
        "robot_id": resolved_robot_id,
        "cell_name": resolved_cell_name,
        "rrn": str(rec["rrn"]).strip() if rec.get("rrn") else None,
        "seq": int(rec["seq"]),
        "verdict": str(rec["verdict"]),
        "record_sha256": rec_sha256,
        "prev_record_sha256": str(rec["prev_record_sha256"]),
        "foreseen_changes_sha256": str(foreseen_sha) if foreseen_sha else None,
        "confirmed_by": confirmed_by,
        "approver_id": approver_id,
        "at": str(rec.get("at") or ""),
        "raw_json": canonical_bytes.decode("utf-8"),
    }


def push_change_to_vault(
    record_or_workspace: Path | str | dict[str, Any],
    *,
    seq: int | None = None,
    robot_id: str | None = None,
    cell_name: str | None = None,
    api_key: str | None = None,
    vault_url: str | None = None,
    timeout_s: float = 10.0,
) -> VaultChangePushResult:
    """Push a signed Change Check record to the Hosted Fleet Vault (`POST /api/vault/changes`).

    Strict Zero-Phone-Home Guarantee: when `GRAFT_VAULT_API_KEY` is unset and `api_key` is
    None/blank, returns an offline `VaultChangePushResult` and makes ZERO network calls.
    """
    resolved_key = _resolve_api_key(api_key)
    if not resolved_key:
        return VaultChangePushResult(
            ok=False,
            status="offline",
            offline=True,
            error="GRAFT_VAULT_API_KEY is not set; fleet vault change sync is opt-in and disabled (zero network calls).",
        )

    try:
        target_url = _resolve_vault_changes_url(vault_url)
        payload = build_vault_change_payload(
            record_or_workspace,
            seq=seq,
            robot_id=robot_id,
            cell_name=cell_name,
        )
    except Exception as exc:
        return VaultChangePushResult(ok=False, status="error", error=str(exc))

    body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body_bytes) > MAX_VAULT_PAYLOAD_BYTES:
        return VaultChangePushResult(
            ok=False,
            status="error",
            http_status=413,
            seq=payload["seq"],
            verdict=payload["verdict"],
            record_sha256=payload["record_sha256"],
            error=f"Vault change payload ({len(body_bytes)} bytes) exceeds 128 KB limit ({MAX_VAULT_PAYLOAD_BYTES} bytes).",
        )

    req = urllib.request.Request(
        url=target_url,
        data=body_bytes,
        method="POST",
        headers={
            "Authorization": f"Bearer {resolved_key}",
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            http_status = int(getattr(resp, "status", 200))
            raw_resp = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return VaultChangePushResult(
            ok=False,
            status="error",
            http_status=int(exc.code),
            seq=payload["seq"],
            verdict=payload["verdict"],
            record_sha256=payload["record_sha256"],
            error=_extract_http_error_message(exc),
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return VaultChangePushResult(
            ok=False,
            status="error",
            seq=payload["seq"],
            verdict=payload["verdict"],
            record_sha256=payload["record_sha256"],
            error=f"Vault network error: {exc}",
        )

    try:
        parsed = json.loads(raw_resp)
    except json.JSONDecodeError as exc:
        return VaultChangePushResult(
            ok=False,
            status="error",
            http_status=http_status,
            seq=payload["seq"],
            verdict=payload["verdict"],
            record_sha256=payload["record_sha256"],
            error=f"Invalid JSON response from vault: {exc}",
        )

    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return VaultChangePushResult(
            ok=False,
            status="error",
            http_status=http_status,
            seq=payload["seq"],
            verdict=payload["verdict"],
            record_sha256=payload["record_sha256"],
            error=str(parsed.get("error", "Vault returned non-ok response."))
            if isinstance(parsed, dict)
            else "Vault returned unexpected response shape.",
        )

    dedup = bool(parsed.get("deduplicated", False))
    return VaultChangePushResult(
        ok=True,
        status="deduplicated" if dedup else "pushed",
        offline=False,
        http_status=http_status,
        change_id=str(parsed.get("id", "")) or None,
        seq=payload["seq"],
        verdict=payload["verdict"],
        record_sha256=payload["record_sha256"],
        retention_until=str(parsed.get("retention_until", "")) or None,
    )


def push_change_chain_to_vault(
    workspace_dir: Path | str,
    *,
    robot_id: str | None = None,
    cell_name: str | None = None,
    api_key: str | None = None,
    vault_url: str | None = None,
    timeout_s: float = 10.0,
) -> list[VaultChangePushResult]:
    """Push all `.robot-gate/changes/<seq>.json` records in sequence order (zero phone-home if key unset)."""
    resolved_key = _resolve_api_key(api_key)
    if not resolved_key:
        return [
            VaultChangePushResult(
                ok=False,
                status="offline",
                offline=True,
                error="GRAFT_VAULT_API_KEY is not set; fleet vault change sync is opt-in and disabled (zero network calls).",
            )
        ]
    root = Path(workspace_dir).resolve()
    changes_dir = root / ".robot-gate" / "changes"
    if not changes_dir.is_dir():
        return []
    files = sorted(
        (
            p
            for p in changes_dir.glob("*.json")
            if not p.name.endswith(".state.json") and p.stem.isdigit()
        ),
        key=lambda p: int(p.stem),
    )
    results: list[VaultChangePushResult] = []
    for rec_file in files:
        res = push_change_to_vault(
            rec_file,
            robot_id=robot_id,
            cell_name=cell_name or root.name,
            api_key=resolved_key,
            vault_url=vault_url,
            timeout_s=timeout_s,
        )
        results.append(res)
    return results
