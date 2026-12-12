"""The audit log's append and chain-check cost, torn last lines, and more than one writer.

Costs are asserted as bytes read and rows checked, never as wall-clock time, so these tests do not
flake on a busy Raspberry Pi. Temp files only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from robot_gate import audit
from robot_gate.audit import (
    GENESIS_HASH,
    RefusalRowLimiter,
    append_audit_record,
    check_audit_chain_cached,
    read_audit_tail_hash,
    read_audit_tail_records,
    verify_audit_chain,
)
from robot_gate.gate_decisions import GateDecisionLog, verify_gate_decisions


def _forget_this_process(path: Path | None = None) -> None:
    """Drop the in-memory head, as if another process had written the file last."""
    audit._TAIL_CACHE.clear()
    audit._VERIFY_SLOTS.clear()


def _grow(path: Path, rows: int) -> None:
    for i in range(rows):
        append_audit_record(path, event="servos.read", decision="ALLOW", details={"i": i, "pad": "x" * 300})


def _rows(path: Path) -> list[dict]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


# --- 1. append cost ----------------------------------------------------------------------------


def test_append_reads_nothing_when_this_process_wrote_last(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 300)
    audit.audit_io_stats.reset()
    for _ in range(50):
        append_audit_record(p, event="e", decision="ALLOW", details={})
    stats = audit.audit_io_stats.snapshot()
    assert stats["appends"] == 50
    assert stats["append_bytes_read"] == 0
    assert stats["append_tail_scans"] == 0
    assert verify_audit_chain(p).valid


def test_append_after_another_writer_reads_only_the_tail_at_any_size(tmp_path: Path) -> None:
    small, big = tmp_path / "small.jsonl", tmp_path / "big.jsonl"
    _grow(small, 100)
    _grow(big, 5000)
    assert big.stat().st_size > 20 * audit._TAIL_CHUNK
    read = {}
    for p in (small, big):
        _forget_this_process()
        audit.audit_io_stats.reset()
        rec = append_audit_record(p, event="e", decision="ALLOW", details={})
        read[p.name] = audit.audit_io_stats.snapshot()["append_bytes_read"]
        assert rec["prev_hash"] == _rows(p)[-2]["hash"]
        assert verify_audit_chain(p).valid
    # The same bounded read at 100 rows and at 5,000 rows (one chunk from the end).
    assert read["big.jsonl"] <= audit._TAIL_CHUNK
    assert read["small.jsonl"] <= audit._TAIL_CHUNK


def test_append_notices_a_row_written_by_someone_else(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 3)
    # Another writer (another process) appends a correctly chained row behind our back.
    prev = _rows(p)[-1]["hash"]
    payload = {"ts": "2026-12-11T00:00:00Z", "event": "cli.check", "decision": "ALLOW", "prev_hash": prev, "details": {}}
    other = {**payload, "hash": audit._compute_record_hash(payload)}
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(other, sort_keys=True, separators=(",", ":")) + "\n")
    rec = append_audit_record(p, event="e", decision="ALLOW", details={})
    assert rec["prev_hash"] == other["hash"]
    assert verify_audit_chain(p).valid


def test_append_follows_a_replaced_or_truncated_file(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 5)
    fresh = tmp_path / "fresh.jsonl"
    _grow(fresh, 2)
    os.replace(fresh, p)
    rec = append_audit_record(p, event="after-replace", decision="ALLOW", details={})
    assert rec["prev_hash"] == _rows(p)[-2]["hash"]
    assert verify_audit_chain(p).valid and verify_audit_chain(p).record_count == 3
    p.write_bytes(b"")
    rec = append_audit_record(p, event="after-truncate", decision="ALLOW", details={})
    assert rec["prev_hash"] == GENESIS_HASH
    assert verify_audit_chain(p).valid


# --- 3. torn last line -------------------------------------------------------------------------


def test_append_survives_a_torn_last_line_and_the_damage_stays_reported(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 3)
    good = _rows(p)
    raw = p.read_bytes()
    torn = raw[:-40]  # a power cut in the middle of the third row
    p.write_bytes(torn)
    _forget_this_process()

    rec = append_audit_record(p, event="after-tear", decision="ALLOW", details={})  # 0.8.0: JSONDecodeError
    after = p.read_bytes()
    assert after.startswith(torn), "nothing already in the file is removed or rewritten"
    assert after[len(torn) : len(torn) + 1] == b"\n", "the new row starts on its own line"
    assert rec["prev_hash"] == good[1]["hash"], "chains from the last complete row"
    append_audit_record(p, event="later", decision="ALLOW", details={})

    res = verify_audit_chain(p)
    assert res.valid is False
    assert res.record_count == 2 and res.head_hash == good[1]["hash"]
    assert res.error is not None and res.error.startswith("line 3: invalid JSON")
    chk = check_audit_chain_cached(p, max_age_s=0.0)
    assert (chk.result.valid, chk.result.record_count, chk.result.error) == (False, 2, res.error)


def test_append_survives_a_bad_line_in_the_middle(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    append_audit_record(p, event="a", decision="ALLOW", details={})
    with p.open("a", encoding="utf-8") as f:
        f.write("not json\n")
    good = append_audit_record(p, event="b", decision="ALLOW", details={})
    rec = append_audit_record(p, event="c", decision="ALLOW", details={})
    assert rec["prev_hash"] == good["hash"]
    assert verify_audit_chain(p).valid is False


def test_a_complete_row_missing_only_its_newline_is_kept_and_chained(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 2)
    last = _rows(p)[-1]
    p.write_bytes(p.read_bytes()[:-1])
    _forget_this_process()
    rec = append_audit_record(p, event="e", decision="ALLOW", details={})
    assert rec["prev_hash"] == last["hash"]
    res = verify_audit_chain(p)
    assert res.valid and res.record_count == 3


def test_gate_decision_log_survives_a_torn_last_line(tmp_path: Path) -> None:
    from robot_gate import gate_decisions

    log = GateDecisionLog(tmp_path / "gd.jsonl")
    common = {"envelope": "sha256:" + "1" * 64, "state_digest": "sha256:" + "2" * 64}
    for i in range(3):
        log.append(principal="gate:hold", authority=None, cmd=None, decision="stop", applied={"action": "hold"}, reason=f"r{i}", **common)
    raw = log.path.read_bytes()
    log.path.write_bytes(raw[:-30])
    gate_decisions._TAIL_CACHE.clear()
    rec = log.append(principal="gate:hold", authority=None, cmd=None, decision="stop", applied={"action": "hold"}, reason="after", **common)
    assert rec["seq"] == 2  # continues after the last complete record
    assert log.path.read_bytes().startswith(raw[:-30])
    assert verify_gate_decisions(log.path).valid is False  # the torn line is still reported


# --- 2. cached chain check ---------------------------------------------------------------------


def test_cached_check_matches_the_full_verify_and_checks_only_new_rows(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 400)
    audit.audit_io_stats.reset()
    first = check_audit_chain_cached(p)
    assert first.how == "full" and first.result == verify_audit_chain(p)
    assert audit.audit_io_stats.snapshot()["verify_rows_checked"] == 400

    audit.audit_io_stats.reset()
    again = check_audit_chain_cached(p)
    assert again.how == "cached" and again.result == first.result
    assert audit.audit_io_stats.snapshot()["verify_rows_checked"] == 0

    append_audit_record(p, event="e", decision="ALLOW", details={})
    audit.audit_io_stats.reset()
    inc = check_audit_chain_cached(p)
    assert inc.how == "incremental" and inc.result == verify_audit_chain(p)
    assert audit.audit_io_stats.snapshot()["verify_rows_checked"] == 1


def test_cached_check_notices_tampering(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 50)
    assert check_audit_chain_cached(p).result.valid

    # An edit that changes the size: noticed at the very next check.
    rows = p.read_text(encoding="utf-8").splitlines()
    rows[10] = rows[10].replace('"decision":"ALLOW"', '"decision":"DENY!"')
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    res = check_audit_chain_cached(p).result
    assert res.valid is False and res == verify_audit_chain(p)


def test_cached_check_notices_an_edit_that_keeps_size_and_mtime_once_the_answer_is_old(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 50)
    assert check_audit_chain_cached(p).result.valid
    st = p.stat()
    rows = p.read_text(encoding="utf-8").splitlines()
    rows[5] = rows[5].replace('"decision":"ALLOW"', '"decision":"DENYY"')  # same length
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert p.stat().st_size == st.st_size
    # Within the bound the cached answer may still be served; once it is older than the bound
    # (max_age_s=0 here), every byte checked before is re-hashed and the edit is found.
    res = check_audit_chain_cached(p, max_age_s=0.0).result
    assert res.valid is False and "hash mismatch" in (res.error or "")


def test_cached_check_follows_full_verify_through_random_damage(tmp_path: Path) -> None:
    import random

    rnd = random.Random(20261211)
    for trial in range(40):
        p = tmp_path / f"log{trial}.jsonl"
        for step in range(15):
            op = rnd.random()
            if op < 0.6 or not p.exists() or p.stat().st_size < 8:
                append_audit_record(p, event=f"e{step}", decision="ALLOW", details={"s": "a b\r"})
            elif op < 0.75:
                b = p.read_bytes()
                p.write_bytes(b[: rnd.randint(1, len(b) - 1)])
            elif op < 0.9:
                b = bytearray(p.read_bytes())
                b[rnd.randrange(len(b))] = ord(rnd.choice("ab{}0 \n"))
                p.write_bytes(bytes(b))
            else:
                with p.open("ab") as f:
                    f.write(rnd.choice([b"\n", b"junk\n", b"{\"x\":1}\n", b"  \n"]))
            full = verify_audit_chain(p)
            assert check_audit_chain_cached(p, max_age_s=0.0).result == full, (trial, step)


# --- tail reads --------------------------------------------------------------------------------


def test_tail_reads_cost_follows_the_limit_not_the_log(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    _grow(p, 3000)
    with p.open("a", encoding="utf-8") as f:
        f.write("torn{\n")
    append_audit_record(p, event="last", decision="DENY", details={})
    audit.audit_io_stats.reset()
    recs = read_audit_tail_records(p, limit=25)
    assert len(recs) == 25 and recs[-1]["event"] == "last"
    assert [r["details"]["i"] for r in recs[:-1]] == list(range(2976, 3000))
    assert audit.audit_io_stats.snapshot()["tail_bytes_read"] <= audit._TAIL_CHUNK
    denies = read_audit_tail_records(p, limit=5, predicate=lambda r: r["decision"] == "DENY")
    assert [r["event"] for r in denies] == ["last"]
    assert read_audit_tail_hash(p) == recs[-1]["hash"]


# --- two processes -----------------------------------------------------------------------------


def test_two_processes_appending_at_once_keep_one_valid_chain(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    append_audit_record(p, event="start", decision="ALLOW", details={})
    code = textwrap.dedent(
        """
        import sys
        from pathlib import Path
        from robot_gate.audit import append_audit_record
        p, who = Path(sys.argv[1]), sys.argv[2]
        for i in range(150):
            append_audit_record(p, event="proc", decision="ALLOW", details={"who": who, "i": i})
        """
    )
    procs = [subprocess.Popen([sys.executable, "-c", code, str(p), who]) for who in ("a", "b", "c")]
    # This process appends at the same time, with its in-memory head going stale under it.
    for i in range(150):
        append_audit_record(p, event="proc", decision="ALLOW", details={"who": "main", "i": i})
    for proc in procs:
        assert proc.wait(timeout=120) == 0
    res = verify_audit_chain(p)
    assert res.valid, res.error
    assert res.record_count == 1 + 4 * 150
    assert check_audit_chain_cached(p).result == res


# --- 5. refusal rows ---------------------------------------------------------------------------


def test_refusal_rows_are_coalesced_per_kind_and_source(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    now = [1000.0]
    lim = RefusalRowLimiter(p, window_s=60.0, clock=lambda: now[0])
    for _ in range(500):
        lim.note("pair.complete", "PAIRING_CODE_INVALID", "10.0.0.9", {"code": "PAIRING_CODE_INVALID"})
    lim.note("pair.complete", "PAIRING_CODE_INVALID", "10.0.0.7", {"code": "PAIRING_CODE_INVALID"})
    lim.note("device.bearer", "DEVICE_BEARER_INVALID", "10.0.0.9", {"code": "DEVICE_BEARER_INVALID"})
    rows = _rows(p)
    assert len(rows) == 3, "one row per kind and source, not one per refusal"
    assert all(r["details"]["count"] == 1 for r in rows)

    now[0] += 61.0
    lim.flush()
    rows = _rows(p)
    summary = [r for r in rows if r["details"].get("coalesced")]
    assert len(summary) == 1
    assert summary[0]["details"]["source"] == "10.0.0.9" and summary[0]["details"]["count"] == 499
    assert sum(r["details"]["count"] for r in rows if r["event"] == "pair.complete") == 501
    assert verify_audit_chain(p).valid


def test_refusal_rows_stay_bounded_with_many_sources(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    lim = RefusalRowLimiter(p, window_s=60.0, max_keys=8, clock=lambda: 5.0)
    for i in range(200):
        lim.note("console.denied", "CONSOLE_LOOPBACK_ONLY", f"10.0.{i}.1", {})
    assert len(_rows(p)) == 9  # 8 sources, then one shared row for every other source


def test_a_refusal_is_answered_even_when_its_row_cannot_be_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(audit, "append_audit_record", broken)
    lim = RefusalRowLimiter(tmp_path / "audit_log.jsonl")
    assert lim.note("pair.complete", "X", "h", {}) is None
