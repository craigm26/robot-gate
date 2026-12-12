"""The audit log after a write cut short, and the evidence the log keeps.

* A torn line (a write cut short by a power cut or a full disk) never stops approvals after a
  restart; any other damage still does (fail closed). ``robot-gate audit repair`` moves torn
  lines aside, writes an ``audit.repair`` row, and refuses any other damage. Status says in plain
  words when the log has a damaged line and how to repair it.
* A torn gate-decision line does not hide the other records.
* Held-back refusal counts are written at shutdown and on a timer.
* The cached chain check never calls a log invalid because a row is being written, and it notices
  an edit that restored the modification time at the next call.
* The ROS 2 batch writer survives a torn line, like the main writer.

robot-gate is a software check (0 PL/SIL). Temp folders, throwaway keys, made-up rows only.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hold_support import WAIT_S, audit_rows, build_cell, wait_for  # noqa: E402
from robot_gate import audit as audit_mod  # noqa: E402
from robot_gate.audit import (  # noqa: E402
    GENESIS_HASH,
    append_audit_record,
    audit_io_stats,
    check_audit_chain_cached,
    verify_audit_chain,
)
from robot_gate.gate_decisions import verify_gate_decisions  # noqa: E402
from robot_gate.server import create_app  # noqa: E402

TORN = b'{"decision":"ALLOW","details":{"x":1},"event":"hitl.spent","ha'


def _audit_path(cell: SimpleNamespace) -> Path:
    return cell.root / cell.cfg.audit_path


def _tear(path: Path) -> None:
    with open(path, "ab") as f:
        f.write(TORN)


def _attest_after_restart(cell: SimpleNamespace) -> tuple[Any, Any]:
    app2 = create_app(cell.root, cell.cfg)
    c2 = TestClient(app2)
    req = c2.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test"})
    assert req.status_code == 200, req.text
    res = c2.post("/v1/hitl/estop-attest", json={"authorization": cell.phone.sign(req.json())})
    return app2.state.runtime, res


# --- M5: a torn line never stops approvals after a restart ----------------------------------


def test_a_torn_last_line_does_not_stop_approvals_after_a_restart(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    assert cell.client.post("/v1/hold", json={"reason": "before the power cut"}).status_code == 200
    p = _audit_path(cell)
    n_lines = len(p.read_bytes().splitlines())
    _tear(p)  # the gate stopped right here: the torn line is the last line
    rt2, res = _attest_after_restart(cell)
    assert rt2.hitl.spent is not None and rt2.hitl.spent_error is None
    assert rt2.hitl.spent_torn_lines == [n_lines + 1]
    assert res.status_code == 200, res.text


def test_a_torn_line_with_rows_after_it_does_not_stop_approvals(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    p = _audit_path(cell)
    cell.client.post("/v1/hold", json={"reason": "before"})
    _tear(p)
    # The gate kept running (a full disk, then space again): later rows chain past the torn line.
    assert cell.client.post("/v1/hold", json={"reason": "after"}).json()["audit_error"] is None
    rt2, res = _attest_after_restart(cell)
    assert rt2.hitl.spent_error is None and len(rt2.hitl.spent_torn_lines) == 1
    assert res.status_code == 200, res.text


@pytest.mark.parametrize("damage", ["broken_row", "not_an_object"])
def test_any_other_damage_still_refuses_approvals_after_a_restart(
    tmp_path: Path, monkeypatch: Any, damage: str
) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    p = _audit_path(cell)
    for i in range(3):
        cell.client.post("/v1/hold", json={"reason": f"h{i}"})
    lines = p.read_bytes().splitlines()
    mid = len(lines) // 2
    if damage == "broken_row":
        lines[mid] = lines[mid][:-5]  # a complete row cut in the middle: the next row chains from it
    else:
        lines[mid] = b"[1, 2, 3]"
    p.write_bytes(b"\n".join(lines) + b"\n")
    app2 = create_app(cell.root, cell.cfg)
    c2 = TestClient(app2)
    rt2 = app2.state.runtime
    assert rt2.hitl.spent is None and rt2.hitl.spent_error
    # Refused when asked, so no Face ID is spent on it (RS2-08) ...
    req = c2.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test"})
    assert req.status_code == 412 and req.json()["code"] == "APPROVALS_UNAVAILABLE", req.text
    # ... and still refused when approved.
    item = rt2.hitl.request_estop_attestation(stop_device_id=None, auth_qr_session_id="qr-test")
    res = c2.post("/v1/hitl/estop-attest", json={"authorization": cell.phone.sign({"decision": "PENDING", **item.public_view()})})
    assert res.status_code == 403 and res.json()["code"] == "HITL_SPENT_JOURNAL_FAILED"


def test_status_says_in_plain_words_how_to_repair_a_torn_line(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    assert cell.client.get("/v1/status").json()["audit_note"] is None
    cell.client.post("/v1/hold", json={"reason": "before"})
    _tear(_audit_path(cell))
    st = cell.client.get("/v1/status").json()
    assert st["audit_valid"] is False
    note = st["audit_note"]
    assert "robot-gate audit repair" in note and "not complete" in note
    # After a restart the gate says that approvals still work.
    app2 = create_app(cell.root, cell.cfg)
    note2 = TestClient(app2).get("/v1/status").json()["audit_note"]
    assert "Approvals still work" in note2


def _run_cli(*argv: str) -> int:
    from robot_gate import cli

    return cli.main(list(argv))


def test_audit_repair_moves_torn_lines_aside_and_writes_a_repair_row(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    p = _audit_path(cell)
    cell.client.post("/v1/hold", json={"reason": "before"})
    _tear(p)
    cell.client.post("/v1/hold", json={"reason": "after"})
    assert verify_audit_chain(p).valid is False
    rows_before = verify_audit_chain(p)
    assert _run_cli("audit", "repair", "--dir", str(cell.root)) == 0
    out = capsys.readouterr().out
    assert "Repaired" in out
    ver = verify_audit_chain(p)
    assert ver.valid is True, ver.error
    assert ver.record_count > rows_before.record_count
    last = json.loads(p.read_text(encoding="utf-8").splitlines()[-1])
    assert last["event"] == "audit.repair" and last["decision"] == "ALLOW"
    assert last["details"]["moved_lines"] and last["details"]["moved_to"].endswith(".torn.jsonl")
    torn_file = p.parent / last["details"]["moved_to"]
    kept = [json.loads(ln) for ln in torn_file.read_text(encoding="utf-8").splitlines()]
    assert len(kept) == 1 and kept[0]["line"] == last["details"]["moved_lines"][0]
    # Running it again finds nothing to do.
    assert _run_cli("audit", "repair", "--dir", str(cell.root)) == 0
    assert "Nothing to repair" in capsys.readouterr().out


def test_audit_repair_refuses_any_other_damage_and_changes_nothing(
    tmp_path: Path, monkeypatch: Any, capsys: Any
) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    p = _audit_path(cell)
    for i in range(3):
        cell.client.post("/v1/hold", json={"reason": f"h{i}"})
    lines = p.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[1])
    row["details"]["reason"] = "edited"  # still JSON, but the hash no longer matches
    lines[1] = json.dumps(row, sort_keys=True, separators=(",", ":"))
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _tear(p)
    before = p.read_bytes()
    assert _run_cli("audit", "repair", "--dir", str(cell.root)) == 1
    assert "Nothing was changed" in capsys.readouterr().err
    assert p.read_bytes() == before
    assert not list(p.parent.glob("*.torn.jsonl"))


# --- M6: a torn gate-decision line does not hide the other records --------------------------


def test_a_torn_gate_decision_line_keeps_every_other_record(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    for i in range(3):
        cell.client.post("/v1/hold", json={"reason": f"h{i}"})
    gd = rt.hitl.decisions.path
    with open(gd, "ab") as f:
        f.write(b'{"applied":{"act')
    cell.client.post("/v1/hold", json={"reason": "after the tear"})
    exp = cell.client.get("/v1/audit/gate-decisions").json()
    assert len(exp["records"]) == 4
    assert exp["chain"]["valid"] is False and exp["chain"]["record_count"] == 4
    assert any(e.startswith("line 4:") for e in exp["chain"]["errors"]), exp["chain"]["errors"]
    # Apart from the torn line the chain links across it.
    assert [e for e in exp["chain"]["errors"] if not e.startswith("line ")] == []
    ver = verify_gate_decisions(gd)
    assert ver.record_count == 4 and not ver.valid
    assert any(e.startswith("line 4:") for e in ver.errors)


# --- M7: held-back refusal counts are written at shutdown and on a timer ---------------------


def _bearer_counts(cell: SimpleNamespace) -> int:
    return sum(int(r["details"].get("count", 0)) for r in audit_rows(cell) if r.get("event") == "device.bearer")


def test_held_back_refusal_counts_are_written_at_shutdown(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    with TestClient(cell.app) as c:  # runs the lifespan, so the gate shuts down at the end
        for _ in range(50):
            c.post("/v1/plan/dry-run", json={}, headers={"Authorization": "Bearer rgd_guess"})
        assert _bearer_counts(cell) == 1
    assert _bearer_counts(cell) == 50


def test_held_back_refusal_counts_are_written_on_a_timer(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    rt.refusal_rows.window_s = 0.2
    rt.refusal_flush_interval_s = 0.05
    with TestClient(cell.app) as c:
        for _ in range(5):
            c.post("/v1/plan/dry-run", json={}, headers={"Authorization": "Bearer rgd_guess"})
        # No further request and no status read: the timer writes the held-back count.
        assert wait_for(lambda: _bearer_counts(cell) == 5, 10)


# --- L1, L5: the cached chain check ---------------------------------------------------------


def _row_bytes(prev_hash: str, n: int) -> bytes:
    payload = {"ts": "2026-12-11T00:00:00Z", "event": "test.row", "decision": "ALLOW", "prev_hash": prev_hash, "details": {"n": n}}
    rec = {**payload, "hash": audit_mod._compute_record_hash(payload)}
    return (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode()


@pytest.mark.skipif(audit_mod.fcntl is None, reason="needs flock")
def test_the_cached_check_waits_for_a_row_being_written(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    head = GENESIS_HASH
    for i in range(3):
        head = append_audit_record(p, event="test.row", decision="ALLOW", details={"n": i})["hash"]
    assert check_audit_chain_cached(p).result.valid
    row = _row_bytes(head, 99)
    writing, finish = threading.Event(), threading.Event()

    def writer() -> None:
        with open(p, "ab", buffering=0) as f:
            audit_mod.fcntl.flock(f.fileno(), audit_mod.fcntl.LOCK_EX)
            try:
                f.write(row[: len(row) // 2])
                writing.set()
                finish.wait(WAIT_S)
                f.write(row[len(row) // 2 :])
            finally:
                audit_mod.fcntl.flock(f.fileno(), audit_mod.fcntl.LOCK_UN)

    w = threading.Thread(target=writer)
    w.start()
    assert writing.wait(WAIT_S)
    out: dict[str, Any] = {}
    chk = threading.Thread(target=lambda: out.update(c=check_audit_chain_cached(p)))
    chk.start()
    chk.join(0.3)  # long enough for a check that does not wait to finish
    finish.set()
    w.join(WAIT_S)
    chk.join(WAIT_S)
    res = out["c"].result
    assert res.valid is True, res.error
    assert res.record_count == 4


def test_the_cached_check_notices_an_edit_that_restored_the_mtime(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    for i in range(5):
        append_audit_record(p, event="test.row", decision="ALLOW", details={"n": i})
    assert check_audit_chain_cached(p).result.valid
    st = os.stat(p)
    time.sleep(0.05)
    data = p.read_bytes()
    edited = data.replace(b'"n":2', b'"n":7', 1)
    assert len(edited) == len(data) and edited != data
    with open(p, "r+b") as f:
        f.write(edited)
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    res = check_audit_chain_cached(p)
    assert res.result.valid is False and "hash mismatch" in (res.result.error or "")


def test_an_append_after_an_mtime_restored_edit_reads_the_tail_again(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    for i in range(3):
        append_audit_record(p, event="test.row", decision="ALLOW", details={"n": i})
    st = os.stat(p)
    time.sleep(0.05)
    data = p.read_bytes()
    with open(p, "r+b") as f:
        f.write(data.replace(b'"n":2', b'"n":8', 1))
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    scans = audit_io_stats.snapshot()["append_tail_scans"]
    append_audit_record(p, event="test.row", decision="ALLOW", details={"n": 3})
    assert audit_io_stats.snapshot()["append_tail_scans"] == scans + 1


# --- L4: the ROS 2 batch writer survives a torn line -----------------------------------------


def test_the_ros2_batch_writer_survives_a_torn_line(tmp_path: Path) -> None:
    from robot_gate.ros2_adapter import ROS2BoundaryGate

    with ROS2BoundaryGate(tmp_path, audit_async=True) as gate:
        p = gate.audit_path
        head = ""
        for i in range(2):
            head = append_audit_record(p, event="test.row", decision="ALLOW", details={"n": i})["hash"]
        _tear(p)
        assert gate._audit_queue is not None
        gate._audit_queue.put((p, "ros2.test", "ALLOW", {"n": 2}))
        gate.flush_audit()
        assert gate._audit_worker_error is None, gate._audit_worker_error
        lines = p.read_bytes().split(b"\n")
        assert lines[2] == TORN, "the torn line stays where it was"
        new = json.loads(lines[3])
        assert new["event"] == "ros2.test" and new["prev_hash"] == head
