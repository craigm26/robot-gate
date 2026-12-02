"""Offline-verifiable SHA-256 hash-chained audit log (EU 2023/1230 traceability)."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from .bounded_bridge import sha256_canonical

GENESIS_HASH = "0" * 64
_AUDIT_THREAD_LOCK = threading.Lock()


@dataclass(frozen=True)
class AuditVerifyResult:
    valid: bool
    record_count: int
    head_hash: str
    error: str | None = None


def _compute_record_hash(entry_without_hash: dict[str, Any]) -> str:
    return sha256_canonical(entry_without_hash)


def read_audit_tail_hash(audit_path: Path) -> str:
    if not audit_path.exists():
        return GENESIS_HASH
    last_hash = GENESIS_HASH
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        last_hash = str(rec.get("hash", GENESIS_HASH))
    return last_hash


def append_audit_record(
    audit_path: Path,
    *,
    event: str,
    decision: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Append a hash-chained audit record (thread-safe & inter-process locked)."""
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with _AUDIT_THREAD_LOCK:
        with audit_path.open("a+", encoding="utf-8") as f:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                f.seek(0)
                prev_hash = GENESIS_HASH
                for line in f.read().splitlines():
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    prev_hash = str(rec.get("hash", GENESIS_HASH))
                payload = {
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "event": event,
                    "decision": decision,
                    "prev_hash": prev_hash,
                    "details": details,
                }
                rec_hash = _compute_record_hash(payload)
                record = {**payload, "hash": rec_hash}
                f.seek(0, os.SEEK_END)
                f.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
                f.flush()
            finally:
                if fcntl is not None:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    return record


def _verify_js_entry_signature(
    entry_hash: str, sig_b64: str, public_key_path: Path | None
) -> tuple[bool, str | None]:
    if public_key_path is None or not public_key_path.exists():
        return True, None
    import base64

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        pub = serialization.load_pem_public_key(public_key_path.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            return False, "public key is not Ed25519"
        raw_sig = sig_b64.strip()
        pad = "=" * (-len(raw_sig) % 4)
        sig_bytes = (
            base64.urlsafe_b64decode(raw_sig + pad)
            if ("-" in raw_sig or "_" in raw_sig)
            else base64.b64decode(raw_sig + pad)
        )
        pub.verify(sig_bytes, entry_hash.encode("utf-8"))
        return True, None
    except InvalidSignature:
        return False, "invalid Ed25519 audit entry signature"
    except Exception as exc:
        return False, f"audit entry signature check error: {exc}"


def verify_audit_chain(
    audit_path: Path, *, public_key_path: Path | None = None
) -> AuditVerifyResult:
    """Cryptographically verify the entire SHA-256 hash chain offline.

    Supports both Python `robot-gate` records (`prev_hash`/`hash`) and JS
    `cell-scaffolder.mjs` records (`prevHash`/`entryHash`, optional Ed25519 `signature`).
    """
    if not audit_path.exists():
        return AuditVerifyResult(valid=True, record_count=0, head_hash=GENESIS_HASH)

    prev = GENESIS_HASH
    count = 0
    for idx, raw_line in enumerate(audit_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw_line.strip():
            continue
        try:
            rec = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return AuditVerifyResult(
                valid=False,
                record_count=count,
                head_hash=prev,
                error=f"line {idx}: invalid JSON ({exc})",
            )
        if not isinstance(rec, dict):
            return AuditVerifyResult(
                valid=False,
                record_count=count,
                head_hash=prev,
                error=f"line {idx}: expected JSON object",
            )

        is_js_format = "entryHash" in rec or "prevHash" in rec
        if is_js_format:
            recorded_prev = rec.get("prevHash")
            recorded_hash = rec.get("entryHash")
            if recorded_prev != prev:
                return AuditVerifyResult(
                    valid=False,
                    record_count=count,
                    head_hash=prev,
                    error=f"line {idx}: broken prevHash link (expected {prev[:12]}..., got {str(recorded_prev)[:12]}...)",
                )
            body = {k: v for k, v in rec.items() if k not in ("entryHash", "signature")}
            expected_hash = _compute_record_hash(body)
            expected_hex = expected_hash.removeprefix("sha256:")
            if recorded_hash not in (expected_hash, expected_hex):
                return AuditVerifyResult(
                    valid=False,
                    record_count=count,
                    head_hash=prev,
                    error=f"line {idx}: entryHash mismatch (tampering detected)",
                )
            sig = rec.get("signature")
            if isinstance(sig, str) and sig.strip():
                sig_ok, sig_err = _verify_js_entry_signature(
                    str(recorded_hash), sig, public_key_path
                )
                if not sig_ok:
                    return AuditVerifyResult(
                        valid=False,
                        record_count=count,
                        head_hash=prev,
                        error=f"line {idx}: {sig_err}",
                    )
            prev = str(recorded_hash)
            count += 1
            continue

        recorded_prev = rec.get("prev_hash")
        recorded_hash = rec.get("hash")
        if recorded_prev != prev:
            return AuditVerifyResult(
                valid=False,
                record_count=count,
                head_hash=prev,
                error=f"line {idx}: broken prev_hash link (expected {prev[:12]}..., got {str(recorded_prev)[:12]}...)",
            )
        body = {k: v for k, v in rec.items() if k != "hash"}
        expected_hash = _compute_record_hash(body)
        expected_hex = expected_hash.removeprefix("sha256:")
        if recorded_hash not in (expected_hash, expected_hex):
            return AuditVerifyResult(
                valid=False,
                record_count=count,
                head_hash=prev,
                error=f"line {idx}: hash mismatch (tampering detected)",
            )
        prev = str(recorded_hash)
        count += 1

    return AuditVerifyResult(valid=True, record_count=count, head_hash=prev)
