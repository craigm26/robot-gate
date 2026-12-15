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

#: How far back one tail read looks at a time. A row is about 0.5 KiB, so one read almost always
#: holds the last complete row; a longer damaged stretch makes the scan read further back.
_TAIL_CHUNK = 64 * 1024

#: A cached chain check is reused for at most this many seconds while the file's identity, size,
#: modification time and change time are unchanged. Any other change is checked at the next
#: request.
AUDIT_VERIFY_MAX_AGE_S = 5.0

#: The cached chain check waits at most this long for a writer to finish the row it is writing.
_VERIFY_LOCK_WAIT_S = 2.0


class AuditIOStats:
    """Counters for the audit log's file work in this process (tests and cost reports read them)."""

    _FIELDS = (
        "appends",
        "append_tail_scans",
        "append_bytes_read",
        "tail_reads",
        "tail_bytes_read",
        "tail_cache_hits",
        "tail_cache_invalidations",
        "tail_reverified",
        "verify_full",
        "verify_incremental",
        "verify_cache_hits",
        "verify_rows_checked",
        "verify_bytes_hashed",
    )

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._c = dict.fromkeys(self._FIELDS, 0)

    def add(self, field: str, n: int = 1) -> None:
        with self._lock:
            self._c[field] += n

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._c)

    def reset(self) -> None:
        with self._lock:
            self._c = dict.fromkeys(self._FIELDS, 0)


audit_io_stats = AuditIOStats()


@dataclass(frozen=True)
class _TailState:
    """The head of a log as this process last wrote or verified it: file identity, size,
    modification and change times, hash, trailing-newline flag, and tail self-hash status.
    The change time also moves when someone edits the file and puts the modification time back."""

    dev: int
    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int
    head_hash: str
    ends_with_newline: bool = True
    tail_verified: bool = True


_TAIL_CACHE: dict[str, _TailState] = {}


def _stat_matches_tail(cached: _TailState, st: os.stat_result) -> bool:
    return (cached.dev, cached.ino, cached.size, cached.mtime_ns, cached.ctime_ns) == (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )


def invalidate_audit_tail_cache(audit_path: Path | None = None) -> None:
    """Drop cached tail-hash metadata for ``audit_path`` (or all paths when None)."""
    with _AUDIT_THREAD_LOCK:
        if audit_path is None:
            _TAIL_CACHE.clear()
        else:
            _TAIL_CACHE.pop(_cache_key(Path(audit_path)), None)


def get_audit_tail_cache_entry(audit_path: Path) -> dict[str, Any] | None:
    """Return a snapshot of the in-memory tail-hash cache entry for ``audit_path``, or None."""
    key = _cache_key(Path(audit_path))
    with _AUDIT_THREAD_LOCK:
        st = _TAIL_CACHE.get(key)
        if st is None:
            return None
        return {
            "dev": st.dev,
            "ino": st.ino,
            "size": st.size,
            "mtime_ns": st.mtime_ns,
            "ctime_ns": st.ctime_ns,
            "head_hash": st.head_hash,
            "ends_with_newline": st.ends_with_newline,
            "tail_verified": st.tail_verified,
        }


@dataclass(frozen=True)
class AuditVerifyResult:
    valid: bool
    record_count: int
    head_hash: str
    error: str | None = None


def _compute_record_hash(entry_without_hash: dict[str, Any]) -> str:
    return sha256_canonical(entry_without_hash)


def _line_hash_and_verified(raw: bytes) -> tuple[str | None, bool]:
    """Return ``(chain_hash, self_hash_valid)`` for a complete line, or ``(None, False)`` when
    blank or damaged."""
    if not raw.strip():
        return None, False
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, False
    if not isinstance(rec, dict):
        return None, False
    if "entryHash" in rec or "prevHash" in rec:
        recorded = rec.get("entryHash")
        if not isinstance(recorded, str) or not recorded:
            return str(rec.get("entryHash", GENESIS_HASH)), False
        body = {k: v for k, v in rec.items() if k not in ("entryHash", "signature")}
        expected = _compute_record_hash(body)
        valid = recorded in (expected, expected.removeprefix("sha256:"))
        return recorded, valid
    recorded = rec.get("hash")
    if not isinstance(recorded, str) or not recorded:
        return str(rec.get("hash", GENESIS_HASH)), False
    body = {k: v for k, v in rec.items() if k != "hash"}
    expected = _compute_record_hash(body)
    valid = recorded in (expected, expected.removeprefix("sha256:"))
    return recorded, valid


def _line_hash(raw: bytes) -> str | None:
    """The chain hash a complete line carries, or None when the line is blank or damaged."""
    h, _ = _line_hash_and_verified(raw)
    return h


def _pread(fd: int, size: int, offset: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        if hasattr(os, "pread"):
            chunk = os.pread(fd, size - len(out), offset + len(out))
        else:  # pragma: no cover - Windows has no pread
            os.lseek(fd, offset + len(out), os.SEEK_SET)
            chunk = os.read(fd, size - len(out))
        if not chunk:
            break
        out += chunk
    return bytes(out)


def _iter_lines_backward(fd: int, size: int, *, stat_field: str):
    """Yield the file's lines from last to first, reading backward in chunks. The last item is
    the text after the final newline (empty for a file that ends in one)."""
    pos = size
    carry = b""
    while pos > 0:
        n = min(_TAIL_CHUNK, pos)
        pos -= n
        data = _pread(fd, n, pos) + carry
        audit_io_stats.add(stat_field, n)
        parts = data.split(b"\n")
        carry = parts[0] if pos > 0 else b""
        for raw in reversed(parts if pos == 0 else parts[1:]):
            yield raw


def _scan_tail_hash_verified(
    fd: int, size: int, *, stat_field: str = "append_bytes_read"
) -> tuple[str, bool]:
    """Return ``(tail_hash, tail_verified)`` for the last parseable line, reading backward only
    as far as needed. A torn or damaged trailing line is skipped (never removed) and marks
    ``tail_verified=False`` so callers know the tail has unverified damage."""
    saw_damaged = False
    for raw in _iter_lines_backward(fd, size, stat_field=stat_field):
        if not raw.strip():
            continue
        h, valid = _line_hash_and_verified(raw)
        if h is not None:
            return h, (valid and not saw_damaged)
        saw_damaged = True
    return GENESIS_HASH, (not saw_damaged)


def _scan_tail_hash(fd: int, size: int, *, stat_field: str = "append_bytes_read") -> str:
    """The hash of the last line that parses, reading only as far back as needed. A torn or
    damaged line is skipped, never removed: verify_audit_chain still reports it."""
    h, _ = _scan_tail_hash_verified(fd, size, stat_field=stat_field)
    return h


def read_audit_tail_hash(audit_path: Path) -> str:
    """The hash a new row would chain from (the last line that parses), cached O(1) by file
    identity, size, mtime and ctime, and invalidated + re-verified on external truncation or
    modification."""
    key = _cache_key(audit_path)
    with _AUDIT_THREAD_LOCK:
        try:
            fd = os.open(audit_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except FileNotFoundError:
            if _TAIL_CACHE.pop(key, None) is not None:
                audit_io_stats.add("tail_cache_invalidations")
            return GENESIS_HASH
        try:
            st = os.fstat(fd)
            cached = _TAIL_CACHE.get(key)
            if st.st_size == 0:
                if cached is not None:
                    _TAIL_CACHE.pop(key, None)
                    audit_io_stats.add("tail_cache_invalidations")
                return GENESIS_HASH
            if cached is not None and _stat_matches_tail(cached, st):
                audit_io_stats.add("tail_cache_hits")
                return cached.head_hash
            if cached is not None:
                _TAIL_CACHE.pop(key, None)
                audit_io_stats.add("tail_cache_invalidations")
            audit_io_stats.add("tail_reads")
            head_hash, tail_verified = _scan_tail_hash_verified(fd, st.st_size, stat_field="tail_bytes_read")
            ends_nl = _pread(fd, 1, st.st_size - 1) == b"\n"
            audit_io_stats.add("tail_reverified")
            _TAIL_CACHE[key] = _TailState(
                st.st_dev,
                st.st_ino,
                st.st_size,
                st.st_mtime_ns,
                st.st_ctime_ns,
                head_hash,
                ends_with_newline=ends_nl,
                tail_verified=tail_verified,
            )
            return head_hash
        finally:
            os.close(fd)


def read_audit_tail_records(
    audit_path: Path,
    *,
    limit: int,
    predicate: Any = None,
) -> list[dict[str, Any]]:
    """The last ``limit`` rows (oldest first) that parse as JSON objects and pass ``predicate``,
    read backward from the end of the file. Damaged lines are skipped here; the chain check
    reports them."""
    limit = max(0, int(limit))
    if limit == 0:
        return []
    try:
        fd = os.open(audit_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except FileNotFoundError:
        return []
    out: list[dict[str, Any]] = []
    try:
        audit_io_stats.add("tail_reads")
        for raw in _iter_lines_backward(fd, os.fstat(fd).st_size, stat_field="tail_bytes_read"):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(rec, dict):
                continue
            if predicate is not None and not predicate(rec):
                continue
            out.append(rec)
            if len(out) >= limit:
                break
    finally:
        os.close(fd)
    out.reverse()
    return out


def _cache_key(audit_path: Path) -> str:
    return os.path.abspath(audit_path)


def append_audit_record(
    audit_path: Path,
    *,
    event: str,
    decision: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Append a hash-chained audit record.

    Thread-safe (a process-wide lock) and safe across processes (an exclusive ``flock`` on the
    log file for the whole read-tail-and-write step, as every robot-gate writer takes).

    Cost does not grow with the log: the head hash this process last wrote is kept in memory
    with the file's device, inode, size, modification time and change time, and is used only
    when all of them still match after the lock is taken. Otherwise (another process appended,
    or the file was edited, replaced or truncated) only the end of the file is read, back to the
    last line that parses.

    A torn last line (a write cut short by a power cut or a full disk) does not stop later
    appends: the new row starts on a fresh line and chains from the last complete row, and the
    torn line stays in the file, where ``verify_audit_chain`` reports it.
    """
    return append_audit_records(audit_path, [(event, decision, details)])[0]


def append_audit_records(
    audit_path: Path, items: list[tuple[str, str, dict[str, Any]]]
) -> list[dict[str, Any]]:
    """Append several hash-chained records with one lock and one write (the rules of
    :func:`append_audit_record`, including the torn-tail rule). Returns the records written."""
    if not items:
        return []
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    key = _cache_key(audit_path)
    with _AUDIT_THREAD_LOCK:
        for _attempt in range(5):
            # Unbuffered binary append: every write goes to the end of the file (O_APPEND).
            f = open(audit_path, "a+b", buffering=0)  # noqa: SIM115 - closed in finally
            fd = f.fileno()
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                st = os.fstat(fd)
                try:
                    now = os.stat(audit_path)
                except FileNotFoundError:
                    now = None
                if now is None or (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                    # The file was replaced while this call waited for the lock: write to the
                    # file that is at the path now.
                    continue
                cached = _TAIL_CACHE.get(key)
                needs_newline = False
                if st.st_size == 0:
                    if cached is not None:
                        _TAIL_CACHE.pop(key, None)
                        audit_io_stats.add("tail_cache_invalidations")
                    prev_hash = GENESIS_HASH
                elif cached is not None and _stat_matches_tail(cached, st):
                    prev_hash = cached.head_hash
                    needs_newline = not cached.ends_with_newline
                    audit_io_stats.add("tail_cache_hits")
                else:
                    if cached is not None:
                        _TAIL_CACHE.pop(key, None)
                        audit_io_stats.add("tail_cache_invalidations")
                    audit_io_stats.add("append_tail_scans")
                    prev_hash, _tail_ok = _scan_tail_hash_verified(fd, st.st_size, stat_field="append_bytes_read")
                    audit_io_stats.add("tail_reverified")
                    needs_newline = _pread(fd, 1, st.st_size - 1) != b"\n"
                records: list[dict[str, Any]] = []
                chunks: list[bytes] = [b"\n"] if needs_newline else []
                for event, decision, details in items:
                    payload = {
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "event": event,
                        "decision": decision,
                        "prev_hash": prev_hash,
                        "details": details,
                    }
                    rec_hash = _compute_record_hash(payload)
                    record = {**payload, "hash": rec_hash}
                    records.append(record)
                    chunks.append((json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
                    prev_hash = rec_hash
                view = memoryview(b"".join(chunks))
                while view:
                    n = f.write(view)
                    view = view[n or 0 :]
                after = os.fstat(fd)
                _TAIL_CACHE[key] = _TailState(
                    after.st_dev,
                    after.st_ino,
                    after.st_size,
                    after.st_mtime_ns,
                    after.st_ctime_ns,
                    prev_hash,
                    ends_with_newline=True,
                    tail_verified=True,
                )
                audit_io_stats.add("appends", len(records))
                return records
            finally:
                if fcntl is not None:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                f.close()
        raise OSError(f"{audit_path}: the file kept being replaced; audit record not written")


def _verify_js_entry_signature(
    entry_hash: str, sig_b64: str, public_key_path: Path | None
) -> tuple[bool, str | None]:
    """Check a JS audit entry's detached signature over its entryHash (pqc-hybrid-v1, or legacy
    Ed25519 from an Ed25519-only key; an Ed25519-only signature from a hybrid key is rejected)."""
    if public_key_path is None or not public_key_path.exists():
        return True, None
    from . import pqsig

    pub, problem = pqsig.try_load_public_keys(public_key_path)
    if pub is None:
        return False, problem
    res = pqsig.verify(pub, entry_hash.encode("utf-8"), sig_b64.strip())
    if res.ok:
        return True, None
    return False, f"audit entry signature rejected: {res.reason}"


def _check_line(
    raw_line: str, idx: int, prev: str, public_key_path: Path | None
) -> tuple[str | None, str | None]:
    """Check one non-blank line against the chain so far. Returns (new head hash, None) or
    (None, error)."""
    try:
        rec = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        return None, f"line {idx}: invalid JSON ({exc})"
    if not isinstance(rec, dict):
        return None, f"line {idx}: expected JSON object"

    is_js_format = "entryHash" in rec or "prevHash" in rec
    if is_js_format:
        recorded_prev = rec.get("prevHash")
        recorded_hash = rec.get("entryHash")
        if recorded_prev != prev:
            return None, (
                f"line {idx}: broken prevHash link (expected {prev[:12]}..., got {str(recorded_prev)[:12]}...)"
            )
        body = {k: v for k, v in rec.items() if k not in ("entryHash", "signature")}
        expected_hash = _compute_record_hash(body)
        expected_hex = expected_hash.removeprefix("sha256:")
        if recorded_hash not in (expected_hash, expected_hex):
            return None, f"line {idx}: entryHash mismatch (tampering detected)"
        sig = rec.get("signature")
        if isinstance(sig, str) and sig.strip():
            sig_ok, sig_err = _verify_js_entry_signature(str(recorded_hash), sig, public_key_path)
            if not sig_ok:
                return None, f"line {idx}: {sig_err}"
        return str(recorded_hash), None

    recorded_prev = rec.get("prev_hash")
    recorded_hash = rec.get("hash")
    if recorded_prev != prev:
        return None, (
            f"line {idx}: broken prev_hash link (expected {prev[:12]}..., got {str(recorded_prev)[:12]}...)"
        )
    body = {k: v for k, v in rec.items() if k != "hash"}
    expected_hash = _compute_record_hash(body)
    expected_hex = expected_hash.removeprefix("sha256:")
    if recorded_hash not in (expected_hash, expected_hex):
        return None, f"line {idx}: hash mismatch (tampering detected)"
    return str(recorded_hash), None


def verify_audit_chain(
    audit_path: Path, *, public_key_path: Path | None = None
) -> AuditVerifyResult:
    """Cryptographically verify the entire SHA-256 hash chain offline.

    Supports both Python `robot-gate` records (`prev_hash`/`hash`) and JS
    `cell-scaffolder.mjs` records (`prevHash`/`entryHash`, optional pqc-hybrid-v1 or legacy Ed25519 `signature`).
    """
    if not audit_path.exists():
        return AuditVerifyResult(valid=True, record_count=0, head_hash=GENESIS_HASH)

    prev = GENESIS_HASH
    count = 0
    for idx, raw_line in enumerate(audit_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw_line.strip():
            continue
        new_prev, err = _check_line(raw_line, idx, prev, public_key_path)
        if err is not None:
            return AuditVerifyResult(valid=False, record_count=count, head_hash=prev, error=err)
        prev = str(new_prev)
        count += 1

    return AuditVerifyResult(valid=True, record_count=count, head_hash=prev)


# --- Cached chain check (status screens and polls) ------------------------------------------


@dataclass(frozen=True)
class AuditChainCheck:
    """A chain check for status screens: the same answer as :func:`verify_audit_chain` on the
    file as it was at ``checked_at_utc``, plus how it was obtained.

    ``how`` is ``"cached"`` (the file's device, inode, size and modification time were unchanged
    and the answer was at most ``AUDIT_VERIFY_MAX_AGE_S`` old), ``"incremental"`` (every byte
    checked before was re-hashed and found unchanged, so only new rows were checked) or
    ``"full"``.
    """

    result: AuditVerifyResult
    checked_at_utc: str
    how: str


@dataclass
class _VerifyState:
    dev: int
    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int
    consumed: int  # bytes of complete lines (ending in a newline) already checked
    prefix_sha256: bytes  # SHA-256 of those bytes
    prev: str
    count: int
    line_idx: int
    error: str | None  # first error inside the consumed bytes; sticky while they are unchanged
    result: AuditVerifyResult
    checked_mono: float
    checked_at_utc: str


class _VerifySlot:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.state: _VerifyState | None = None


_VERIFY_SLOTS: dict[tuple[str, str], _VerifySlot] = {}
_VERIFY_SLOTS_LOCK = threading.Lock()


def _slot(audit_path: Path, public_key_path: Path | None) -> _VerifySlot:
    key = (_cache_key(audit_path), _cache_key(public_key_path) if public_key_path else "")
    with _VERIFY_SLOTS_LOCK:
        slot = _VERIFY_SLOTS.get(key)
        if slot is None:
            slot = _VERIFY_SLOTS[key] = _VerifySlot()
        return slot


def _read_all(fd: int, start: int, end: int, hasher: Any) -> bytes:
    """Read [start, end) in 1 MiB pieces; feed ``hasher`` when given."""
    out = bytearray()
    pos = start
    while pos < end:
        chunk = _pread(fd, min(1 << 20, end - pos), pos)
        if not chunk:
            break
        if hasher is not None:
            hasher.update(chunk)
        out += chunk
        pos += len(chunk)
    return bytes(out)


def _prefix_unchanged(fd: int, st: _VerifyState) -> tuple[bool, Any]:
    h = hashlib.sha256()
    pos = 0
    while pos < st.consumed:
        chunk = _pread(fd, min(1 << 20, st.consumed - pos), pos)
        if not chunk:
            return False, h
        h.update(chunk)
        pos += len(chunk)
    audit_io_stats.add("verify_bytes_hashed", st.consumed)
    return h.digest() == st.prefix_sha256, h


def _fstat_between_writes(fd: int) -> os.stat_result:
    """The file's stat taken while no writer holds the exclusive lock, so its size ends on a
    complete row (writers write a whole row while they hold it). Waits at most
    ``_VERIFY_LOCK_WAIT_S``; after that the stat is taken without the lock."""
    if fcntl is None:
        return os.fstat(fd)
    deadline = time.monotonic() + _VERIFY_LOCK_WAIT_S
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return os.fstat(fd)
            time.sleep(0.005)
            continue
        except OSError:
            return os.fstat(fd)
        try:
            return os.fstat(fd)
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass


def check_audit_chain_cached(
    audit_path: Path,
    *,
    public_key_path: Path | None = None,
    max_age_s: float = AUDIT_VERIFY_MAX_AGE_S,
) -> AuditChainCheck:
    """The chain check for status screens and polls; never needs the runtime lock.

    Bound on staleness: a change to the file's identity, size, modification time or change time
    is checked at the next call (an edit that puts the modification time back still moves the
    change time). A cached answer for an unchanged file is reused for at most ``max_age_s``
    seconds; after that the next call re-hashes every byte checked so far. When the bytes
    already checked are unchanged, only the rows after them are parsed and hashed; otherwise the
    whole chain is checked again. Concurrent callers for the same file share one computation.

    :func:`verify_audit_chain` stays the full offline check (``robot-gate verify-audit``,
    ``/v1/audit/verify``, Stage 4 of the gate check).

    A row being written is never reported as damage: the file's size is read under a shared
    ``flock`` (writers hold the exclusive one while they write a row), waiting at most
    ``_VERIFY_LOCK_WAIT_S``, and only bytes up to that size are checked.
    """
    slot = _slot(audit_path, public_key_path)
    with slot.lock:
        try:
            fd = os.open(audit_path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except FileNotFoundError:
            slot.state = None
            return AuditChainCheck(
                AuditVerifyResult(valid=True, record_count=0, head_hash=GENESIS_HASH),
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "full",
            )
        try:
            fst = _fstat_between_writes(fd)
            st = slot.state
            mono = time.monotonic()
            if (
                st is not None
                and (st.dev, st.ino, st.size, st.mtime_ns, st.ctime_ns)
                == (fst.st_dev, fst.st_ino, fst.st_size, fst.st_mtime_ns, fst.st_ctime_ns)
                and mono - st.checked_mono <= max_age_s
            ):
                audit_io_stats.add("verify_cache_hits")
                return AuditChainCheck(st.result, st.checked_at_utc, "cached")

            how = "full"
            hasher: Any = None
            if st is not None and (st.dev, st.ino) == (fst.st_dev, fst.st_ino) and fst.st_size >= st.consumed:
                same, hasher = _prefix_unchanged(fd, st)
                if same:
                    how = "incremental"
            if how == "full":
                hasher = hashlib.sha256()
                st = _VerifyState(
                    dev=fst.st_dev, ino=fst.st_ino, size=0, mtime_ns=0, ctime_ns=0, consumed=0, prefix_sha256=b"",
                    prev=GENESIS_HASH, count=0, line_idx=0, error=None,
                    result=AuditVerifyResult(valid=True, record_count=0, head_hash=GENESIS_HASH),
                    checked_mono=mono, checked_at_utc="",
                )
            assert st is not None
            audit_io_stats.add("verify_full" if how == "full" else "verify_incremental")

            prev, count, idx, error = st.prev, st.count, st.line_idx, st.error
            consumed = st.consumed
            partial_text = ""
            if error is None:
                new = _read_all(fd, consumed, fst.st_size, None)
                cut = new.rfind(b"\n") + 1
                complete, partial = new[:cut], new[cut:]
                hasher.update(complete)
                audit_io_stats.add("verify_bytes_hashed", len(complete))
                consumed += len(complete)
                try:
                    lines = complete.decode("utf-8").splitlines()
                except UnicodeDecodeError:
                    lines = []
                    error = f"line {idx + 1}: not UTF-8 text"
                for raw_line in lines:
                    idx += 1
                    if not raw_line.strip():
                        continue
                    audit_io_stats.add("verify_rows_checked")
                    new_prev, err = _check_line(raw_line, idx, prev, public_key_path)
                    if err is not None:
                        error = err
                        break
                    prev = str(new_prev)
                    count += 1
                try:
                    partial_text = partial.decode("utf-8")
                except UnicodeDecodeError:
                    partial_text = "\ufffd"  # cannot parse; reported as invalid JSON below

            # Bytes after the last newline (a row being written, or a torn row) are checked on
            # every call and never become part of the kept state.
            r_prev, r_count, r_error, r_idx = prev, count, error, idx
            if r_error is None:
                for extra in partial_text.splitlines():
                    r_idx += 1
                    if not extra.strip():
                        continue
                    new_prev, err = _check_line(extra, r_idx, r_prev, public_key_path)
                    if err is not None:
                        r_error = err
                        break
                    r_prev = str(new_prev)
                    r_count += 1
            if r_error is not None:
                result = AuditVerifyResult(valid=False, record_count=r_count, head_hash=r_prev, error=r_error)
            else:
                result = AuditVerifyResult(valid=True, record_count=r_count, head_hash=r_prev)
            checked_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            slot.state = _VerifyState(
                dev=fst.st_dev,
                ino=fst.st_ino,
                size=fst.st_size,
                mtime_ns=fst.st_mtime_ns,
                ctime_ns=fst.st_ctime_ns,
                consumed=consumed,
                prefix_sha256=hasher.digest(),
                prev=prev,
                count=count,
                line_idx=idx,
                error=error,
                result=result,
                checked_mono=mono,
                checked_at_utc=checked_at,
            )
            return AuditChainCheck(result, checked_at, how)
        finally:
            os.close(fd)


# --- Torn lines (a write cut short) ---------------------------------------------------------


@dataclass
class AuditLineScan:
    """A line-by-line read of an audit log that tells a torn line from any other damage.

    A line is *torn* when it does not parse as JSON and either nothing that parses follows it,
    or the next row that parses chains from the last complete row before it (``prev_hash`` or
    ``prevHash``). That is what a write cut short by a power cut or a full disk leaves, since
    the next append starts on a fresh line and chains past the torn line. Any other damage (a
    line that is JSON but not an object, or a damaged line the next row chains from) is a
    ``problem``, and callers fail closed on it.
    """

    records: list[tuple[int, dict[str, Any]]]  # (line number, row) for every row that parses
    torn_lines: list[int]
    problem: str | None


def _row_hash(rec: dict[str, Any]) -> str:
    if "entryHash" in rec or "prevHash" in rec:
        return str(rec.get("entryHash", GENESIS_HASH))
    return str(rec.get("hash", GENESIS_HASH))


def _row_prev(rec: dict[str, Any]) -> Any:
    if "entryHash" in rec or "prevHash" in rec:
        return rec.get("prevHash")
    return rec.get("prev_hash")


def scan_audit_lines(data: bytes) -> AuditLineScan:
    """Classify every line of an audit log's bytes (see :class:`AuditLineScan`)."""
    lines = data.split(b"\n")
    records: list[tuple[int, dict[str, Any]]] = []
    torn: list[int] = []
    pending: list[tuple[int, str]] = []  # unparseable lines since the last row that parsed
    last_hash = GENESIS_HASH
    for idx, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            pending.append((idx, f"line {idx}: not complete JSON ({exc})"))
            continue
        if not isinstance(rec, dict):
            return AuditLineScan(records, torn, f"line {idx}: a JSON value that is not an object")
        if pending:
            if _row_prev(rec) != last_hash:
                first_idx, first_err = pending[0]
                return AuditLineScan(
                    records,
                    torn,
                    f"{first_err}; line {idx} does not chain past it, so it is not a write cut short",
                )
            torn.extend(i for i, _ in pending)
            pending = []
        records.append((idx, rec))
        last_hash = _row_hash(rec)
    torn.extend(i for i, _ in pending)
    return AuditLineScan(records, torn, None)


def read_rows_skipping_damage(audit_path: Path) -> list[tuple[int, dict[str, Any]]]:
    """(line number, row) for every line that parses as a JSON object. A torn or damaged line is
    left out and never hides the other rows; the chain check reports it."""
    if not audit_path.exists():
        return []
    out: list[tuple[int, dict[str, Any]]] = []
    for idx, raw in enumerate(audit_path.read_bytes().split(b"\n"), start=1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(rec, dict):
            out.append((idx, rec))
    return out


@dataclass(frozen=True)
class AuditRepairResult:
    ok: bool
    message: str
    moved_lines: tuple[int, ...] = ()
    moved_to: str | None = None
    repair_row_hash: str | None = None


def repair_torn_audit_lines(audit_path: Path) -> AuditRepairResult:
    """Move torn lines (see :class:`AuditLineScan`) out of the log, then append an
    ``audit.repair`` row that names them.

    The torn lines are kept, byte for byte (base64), in ``<log name>.torn.jsonl`` next to the
    log. The log is rewritten only when the result verifies as a complete chain; any other
    damage is refused and nothing is changed. The rewrite holds the writers' exclusive lock and
    replaces the file in one step, so a crash leaves either the old log or the repaired one.
    """
    import base64

    if not audit_path.exists():
        return AuditRepairResult(True, "Nothing to repair: there is no audit log yet.")
    torn_path = audit_path.with_name(audit_path.name.removesuffix(".jsonl") + ".torn.jsonl")
    tmp_path = audit_path.with_name(audit_path.name + ".repair-tmp")
    with _AUDIT_THREAD_LOCK:
        f = open(audit_path, "rb")  # noqa: SIM115 - closed in finally
        try:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            fst = os.fstat(f.fileno())
            now = os.stat(audit_path)
            if (now.st_dev, now.st_ino) != (fst.st_dev, fst.st_ino):
                return AuditRepairResult(False, "The audit log was replaced during the repair. Nothing was changed. Run it again.")
            data = _read_all(f.fileno(), 0, fst.st_size, None)
            scan = scan_audit_lines(data)
            if scan.problem is not None:
                return AuditRepairResult(
                    False,
                    f"The audit log has damage that is not a write cut short ({scan.problem}). "
                    "Nothing was changed. A person needs to look at this log.",
                )
            if not scan.torn_lines:
                return AuditRepairResult(True, "Nothing to repair: the audit log has no torn line.")
            drop = set(scan.torn_lines)
            lines = data.split(b"\n")
            kept = [raw for i, raw in enumerate(lines, start=1) if i not in drop and raw.strip()]
            new_data = b"".join(raw + b"\n" for raw in kept)
            tmp_path.write_bytes(new_data)
            ver = verify_audit_chain(tmp_path)
            if not ver.valid:
                tmp_path.unlink(missing_ok=True)
                return AuditRepairResult(
                    False,
                    f"Without its torn lines the audit log still does not verify ({ver.error}). "
                    "Nothing was changed. A person needs to look at this log.",
                )
            removed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            with open(torn_path, "ab") as tf:
                for i in scan.torn_lines:
                    raw = lines[i - 1]
                    tf.write(
                        (
                            json.dumps(
                                {
                                    "line": i,
                                    "removed_at": removed_at,
                                    "sha256": hashlib.sha256(raw).hexdigest(),
                                    "bytes_b64": base64.b64encode(raw).decode("ascii"),
                                },
                                sort_keys=True,
                                separators=(",", ":"),
                            )
                            + "\n"
                        ).encode("utf-8")
                    )
                tf.flush()
                os.fsync(tf.fileno())
            try:
                os.chmod(tmp_path, os.stat(audit_path).st_mode & 0o7777)
            except OSError:
                pass
            with open(tmp_path, "rb") as tmp_f:
                os.fsync(tmp_f.fileno())
            os.replace(tmp_path, audit_path)
            _TAIL_CACHE.pop(_cache_key(audit_path), None)
        finally:
            if fcntl is not None:
                try:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            f.close()
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
    rec = append_audit_record(
        audit_path,
        event="audit.repair",
        decision="ALLOW",
        details={
            "moved_lines": list(scan.torn_lines),
            "moved_to": torn_path.name,
            "reason": "torn lines (writes cut short) moved aside; every other row kept unchanged",
        },
    )
    n = len(scan.torn_lines)
    return AuditRepairResult(
        True,
        f"Repaired: moved {n} torn line{'s' if n != 1 else ''} to {torn_path.name} and wrote an audit.repair row.",
        moved_lines=tuple(scan.torn_lines),
        moved_to=torn_path.name,
        repair_row_hash=rec["hash"],
    )


# --- Refusals from callers without credentials -----------------------------------------------


class RefusalRowLimiter:
    """Coalesces audit rows for refusals that need no credentials to cause (an unknown device
    bearer, a wrong pairing code, a wrong clear token, a console call from another host).

    Per (event, code, source) the first refusal in a window writes its row at once, with
    ``"count": 1``. Further refusals in the same window write nothing; when the window has
    passed, the next refusal of any kind (or :meth:`flush`) writes one row with ``"count"`` set to
    how many were held back. So one source can add at most two rows per key per window. The
    gate also calls :meth:`flush` on a timer and at shutdown, so a held-back count is lost only
    when the process ends without its shutdown (a crash or a power cut). Accepted events never
    pass through here.

    Writes are best effort: a refusal is answered as a refusal even when its row cannot be
    written.
    """

    def __init__(self, audit_path: Path, *, window_s: float = 60.0, max_keys: int = 1024, clock: Any = None) -> None:
        self.audit_path = audit_path
        self.window_s = float(window_s)
        self.max_keys = int(max_keys)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        # key -> [window start, held-back count, last details, first held-back utc, last held-back utc]
        self._open: dict[tuple[str, str, str], list[Any]] = {}

    def _write(self, event: str, details: dict[str, Any]) -> dict[str, Any] | None:
        try:
            return append_audit_record(self.audit_path, event=event, decision="DENY", details=details)
        except Exception:  # noqa: BLE001 - the refusal stands without its row
            return None

    def _flush_locked(self, now: float, *, force: bool = False) -> None:
        for key in [k for k, v in self._open.items() if force or now - v[0] >= self.window_s]:
            start, held, details, first_utc, last_utc = self._open.pop(key)
            if held:
                event, code, source = key
                self._write(
                    event,
                    {
                        **details,
                        "source": source,
                        "count": held,
                        "coalesced": True,
                        "first_at": first_utc,
                        "last_at": last_utc,
                        "window_s": self.window_s,
                    },
                )

    def flush(self, *, force: bool = False) -> None:
        """Write the held-back count for every window that has passed (all of them with force)."""
        with self._lock:
            self._flush_locked(self._clock(), force=force)

    def note(self, event: str, code: str, source: str, details: dict[str, Any]) -> dict[str, Any] | None:
        """Record one refusal. Returns the row written now, or None when it was coalesced."""
        now = self._clock()
        utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        src = str(source or "unknown")[:80]
        with self._lock:
            self._flush_locked(now)
            key = (event, str(code), src)
            if key not in self._open and len(self._open) >= self.max_keys:
                key = (event, str(code), "other-sources")
            slot = self._open.get(key)
            if slot is not None:
                slot[1] += 1
                slot[2] = dict(details)
                slot[3] = slot[3] or utc
                slot[4] = utc
                return None
            self._open[key] = [now, 0, dict(details), None, None]
            return self._write(event, {**details, "source": key[2], "count": 1, "window_s": self.window_s})
