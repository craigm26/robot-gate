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


def verify_audit_chain(audit_path: Path) -> AuditVerifyResult:
    """Cryptographically verify the entire SHA-256 hash chain offline."""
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
        if recorded_hash != expected_hash:
            return AuditVerifyResult(
                valid=False,
                record_count=count,
                head_hash=prev,
                error=f"line {idx}: hash mismatch (tampering detected)",
            )
        prev = expected_hash
        count += 1

    return AuditVerifyResult(valid=True, record_count=count, head_hash=prev)
