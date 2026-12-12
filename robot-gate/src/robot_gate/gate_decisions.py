"""Bounded Embodiment ``gate-decision-0.1`` records (RCAN Appendix C, requirement R5).

robot-gate writes one record per decision on an authority-gated action (a live move, arming,
a trust promotion, an E-stop attestation) and per software hold. The records form their own
append-only chain next to the robot-gate audit chain:

* ``prev`` is the ``hash`` of the previous record; the first record's ``prev`` is ``sha256:``
  followed by 64 zeros;
* ``hash`` is ``sha256:`` + SHA-256 over the RFC 8785 canonical JSON of the record without
  ``hash`` (``bounded_embodiment.canonical.sha256_jcs``);
* ``seq`` starts at 0 and is contiguous.

The schema is the one ``bounded-embodiment`` ships (``bounded_embodiment.schema`` name
``gate-decision-0.1``); this module adds no members. ``principal`` is the approver's
``principal_id`` and ``authority`` the AUTHORIZE ``message_id``. A record with a null
``authority`` is never ``allow`` or ``clamp``: :meth:`GateDecisionLog.append` refuses to write
one and :func:`verify_gate_decisions` reports one as an error.

These records are evidence, not a safety function: robot-gate is a software check with no
safety rating (0 PL/SIL) and never replaces the hardwired ISO 13850 E-stop.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from bounded_embodiment.canonical import sha256_jcs

SCHEMA_NAME = "gate-decision-0.1"
SCHEMA_ID = "https://rcan.dev/schemas/gate-decision.json"
RECORD_TYPE = "gate_decision"
GENESIS = "sha256:" + "0" * 64
DEFAULT_LOG_REL = ".robot-gate/gate_decisions.jsonl"

ALLOW = "allow"
CLAMP = "clamp"
REJECT = "reject"
STOP = "stop"
DECISIONS = (ALLOW, CLAMP, REJECT, STOP)

#: The principal for decisions the gate originates itself (BE: "the gate's own identity").
GATE_PRINCIPAL_HOLD = "gate:hold"
GATE_PRINCIPAL_BUS_GUARD = "gate:bus-guard"
#: The principal when a caller presented no verifiable identity.
UNAUTHENTICATED_PRINCIPAL = "unauthenticated"

_THREAD_LOCK = threading.Lock()

# The head each log had when this process last wrote it: (dev, ino, size, mtime_ns, ctime_ns) ->
# (seq, hash) of the next record. Used only while all five still match after the file lock is
# taken.
_TAIL_CACHE: dict[str, tuple[tuple[int, int, int, int, int], tuple[int, str]]] = {}


def _next_seq_and_prev(fd: int, size: int) -> tuple[int, str]:
    """(seq, prev) for the next record, from the last line that parses, read backward from the
    end. A torn or damaged line is skipped, never removed; verify_gate_decisions reports it."""
    from .audit import _iter_lines_backward

    for raw in _iter_lines_backward(fd, size, stat_field="append_bytes_read"):
        if not raw.strip():
            continue
        try:
            last = json.loads(raw.decode("utf-8"))
            return int(last["seq"]) + 1, str(last["hash"])
        except (ValueError, UnicodeDecodeError, KeyError, TypeError):
            continue
    return 0, GENESIS


class GateDecisionError(ValueError):
    """A record that must not be written (for example ``allow`` with no authority)."""


def record_hash(record: Mapping[str, Any]) -> str:
    """``sha256:`` + SHA-256 of the canonical JSON of ``record`` without ``hash``."""
    return sha256_jcs({k: v for k, v in record.items() if k != "hash"})


def read_rows_with_errors(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Every record that parses, and one error per line that does not ("line N: ..."). A torn
    or damaged line never hides the other records."""
    if not path.exists():
        return [], []
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    for idx, raw in enumerate(path.read_bytes().split(b"\n"), start=1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            errors.append(f"line {idx}: not complete JSON ({exc})")
            continue
        if not isinstance(rec, dict):
            errors.append(f"line {idx}: not a JSON object")
            continue
        rows.append(rec)
    return rows, errors


def _read_rows(path: Path) -> list[dict[str, Any]]:
    return read_rows_with_errors(path)[0]


class GateDecisionLog:
    """Append-only ``gate-decision-0.1`` chain in a JSON Lines file."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def read(self) -> list[dict[str, Any]]:
        """Every record that parses (a damaged line is skipped; see :meth:`read_with_errors`)."""
        return _read_rows(self.path)

    def read_with_errors(self) -> tuple[list[dict[str, Any]], list[str]]:
        return read_rows_with_errors(self.path)

    def append(
        self,
        *,
        principal: str,
        authority: str | None,
        cmd: Mapping[str, Any] | None,
        decision: str,
        applied: Mapping[str, Any] | None,
        envelope: str,
        state_digest: str,
        reason: str | None = None,
        t_ms: int | None = None,
    ) -> dict[str, Any]:
        """Append one record and return it. Raises :class:`GateDecisionError` for a record the
        schema or the null-authority rule forbids; nothing is written then."""
        if decision not in DECISIONS:
            raise GateDecisionError(f"decision must be one of {DECISIONS}, not {decision!r}")
        if not isinstance(principal, str) or not principal:
            raise GateDecisionError("principal must be a non-empty string")
        if authority is not None and (not isinstance(authority, str) or not authority):
            raise GateDecisionError("authority must be a non-empty string or null")
        if authority is None and decision in (ALLOW, CLAMP):
            raise GateDecisionError(f"a decision with no authority can never be {decision!r}")
        if decision == REJECT and applied is not None:
            raise GateDecisionError("a reject applies nothing (applied must be null)")
        if decision in (ALLOW, CLAMP, STOP) and not isinstance(applied, Mapping):
            raise GateDecisionError(f"a {decision!r} record needs the applied command")
        if decision in (CLAMP, REJECT, STOP) and not (isinstance(reason, str) and reason):
            raise GateDecisionError(f"a {decision!r} record needs a reason")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        key = os.path.abspath(self.path)
        with _THREAD_LOCK:
            # Same scheme as the audit log (robot_gate.audit.append_audit_record): the head is
            # kept in memory with the file's identity and size, and on any mismatch only the end
            # of the file is read. Cost does not grow with the log.
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a+b", buffering=0) as f:
                if fcntl is not None:
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                try:
                    st = os.fstat(f.fileno())
                    ident = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                    cached = _TAIL_CACHE.get(key)
                    needs_newline = False
                    if st.st_size == 0:
                        seq, prev = 0, GENESIS
                    elif cached is not None and cached[0] == ident:
                        seq, prev = cached[1]
                    else:
                        from .audit import _pread

                        seq, prev = _next_seq_and_prev(f.fileno(), st.st_size)
                        needs_newline = _pread(f.fileno(), 1, st.st_size - 1) != b"\n"
                    record: dict[str, Any] = {
                        "type": RECORD_TYPE,
                        "seq": seq,
                        "t": int(t_ms if t_ms is not None else time.time() * 1000),
                        "principal": principal,
                        "authority": authority,
                        "cmd": dict(cmd) if cmd is not None else None,
                        "decision": decision,
                        "applied": dict(applied) if applied is not None else None,
                    }
                    if reason:
                        record["reason"] = reason[:500]
                    record["envelope"] = envelope
                    record["state_digest"] = state_digest
                    record["prev"] = prev
                    record["hash"] = record_hash(record)
                    line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
                    view = memoryview((b"\n" if needs_newline else b"") + line.encode("utf-8"))
                    while view:
                        n = f.write(view)
                        view = view[n or 0 :]
                    os.fsync(f.fileno())
                    after = os.fstat(f.fileno())
                    _TAIL_CACHE[key] = (
                        (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                        (seq + 1, record["hash"]),
                    )
                finally:
                    if fcntl is not None:
                        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        return record


@dataclass
class GateDecisionVerifyResult:
    valid: bool
    record_count: int
    head_hash: str
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "record_count": self.record_count,
            "head_hash": self.head_hash,
            "errors": list(self.errors),
        }


def verify_gate_decisions(
    rows: Iterable[Mapping[str, Any]] | Path, *, line_errors: Iterable[str] = ()
) -> GateDecisionVerifyResult:
    """Check every record against the ``bounded-embodiment`` ``gate-decision-0.1`` schema, the
    ``seq``/``prev``/``hash`` chain, and the null-authority rule. Never raises.

    Given a path, a line that does not parse is reported ("line N: ...") and the records around
    it are still checked; ``line_errors`` passes such errors along with rows read elsewhere."""
    from bounded_embodiment.schema import validate as be_validate

    errors: list[str] = list(line_errors)
    try:
        if isinstance(rows, Path):
            items, read_errors = read_rows_with_errors(rows)
            errors.extend(read_errors)
        else:
            items = [dict(r) for r in rows]
    except (OSError, ValueError) as exc:
        return GateDecisionVerifyResult(False, 0, GENESIS, [f"unreadable: {exc}"])
    prev = GENESIS
    for i, rec in enumerate(items):
        where = f"record {i}"
        for finding in be_validate(rec, SCHEMA_NAME):
            errors.append(f"{where}: schema: {getattr(finding, 'detail', finding)}")
        if rec.get("seq") != i:
            errors.append(f"{where}: seq {rec.get('seq')!r} is not {i}")
        if rec.get("prev") != prev:
            errors.append(f"{where}: prev does not link to the previous record")
        try:
            expect = record_hash(rec)
        except Exception as exc:  # noqa: BLE001 - report, never raise
            expect = None
            errors.append(f"{where}: not canonicalizable ({exc})")
        if expect is not None and rec.get("hash") != expect:
            errors.append(f"{where}: hash does not match the record")
        if rec.get("authority") is None and rec.get("decision") in (ALLOW, CLAMP):
            errors.append(f"{where}: {rec.get('decision')} with a null authority")
        prev = str(rec.get("hash"))
    return GateDecisionVerifyResult(not errors, len(items), prev if items else GENESIS, errors)
