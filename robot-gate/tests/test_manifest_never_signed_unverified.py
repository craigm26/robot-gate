"""ROBOT.md: the gate never signs what does not verify, and changes it atomically under the
manifest lock (RS2-01, RS2-V02, RS1-02, RS1-V01, the gate half of RS4-V01).

- Enrollment refuses with ``MANIFEST_SIGNATURE_INVALID`` unless the current ROBOT.md is signed
  and verifies; ``/v1/ready`` says ``next: manifest_invalid`` (``blocked_by:
  manifest_signature``).
- The live check verifies ROBOT.md before it builds or signs an envelope, and writes none when
  that fails.
- A change is signed in memory, written to a temporary file beside ROBOT.md and put in place in
  one step, under ``.robot-gate/manifest.lock``. On any failure ROBOT.md is byte for byte as
  before and the reply says so. The cell is disarmed, at L0 and the E-stop statement void before
  the write.
- ``robot-gate sign`` takes the same lock and the same write, and still signs what is there.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Cockpit  # noqa: E402
from robot_gate import cli, pqsig  # noqa: E402
from robot_gate import manifest as manifest_mod  # noqa: E402
from robot_gate.manifest import verify_manifest_signature  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import _enroll  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone, ready  # noqa: E402

MANIFEST_LOCK_REL = ".robot-gate/manifest.lock"


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _md(cell: SimpleNamespace) -> Path:
    return cell.root / cell.cfg.manifest_path


def _sig_ok(cell: SimpleNamespace) -> bool:
    pub = cell.root / cell.cfg.public_key_path
    return verify_manifest_signature(_md(cell), pub, expected_kid=cell.cfg.signing_kid).valid


def _tamper(cell: SimpleNamespace) -> bytes:
    """Edit a bound after signing, as someone with write access to the folder could."""
    md = _md(cell)
    text = md.read_text(encoding="utf-8")
    assert "max_contact_force_n: 25.0" in text
    md.write_text(text.replace("max_contact_force_n: 25.0", "max_contact_force_n: 999.0", 1), encoding="utf-8")
    assert not _sig_ok(cell)
    return md.read_bytes()


def _waiting_phone(cell: SimpleNamespace) -> dict[str, Any]:
    from hitl_support import Phone

    return pair_phone(cell, Phone("approver-phone-new"), confirm=False)


def _armed_at_l1(cell: SimpleNamespace) -> None:
    pair_phone(cell, cell.phone)
    ck = Cockpit(cell.client, cell.phone)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    ck.attest()
    r = console(cell).post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE",
                                                       "expect_no_card": True, "draw_card": False})
    assert r.status_code == 200, r.text
    p = ck.promote(arm=True)
    assert p.status_code == 200 and p.json()["armed"] is True, p.json()


class _HeldManifestLock:
    """Another process's hold on the manifest lock (a second open file description)."""

    def __init__(self, root: Path) -> None:
        path = root / MANIFEST_LOCK_REL
        path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def release(self) -> None:
        os.close(self.fd)


# --- RS2-01 / RS2-V02: never sign what does not verify -----------------------------------------


def test_enrollment_refuses_a_manifest_that_does_not_verify(cell: SimpleNamespace) -> None:
    got = _waiting_phone(cell)
    before = _tamper(cell)
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "MANIFEST_SIGNATURE_INVALID"
    assert str(cell.root) not in r.text
    assert _md(cell).read_bytes() == before and not _sig_ok(cell)
    # The enrollment waits: after the owner checks the change and signs, the code still works.
    assert cli.main(["sign", "--dir", str(cell.root)]) == 0
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200 and r.json()["enrolled"] is True, r.text
    assert _sig_ok(cell)


def test_ready_says_manifest_invalid(cell: SimpleNamespace) -> None:
    got = _waiting_phone(cell)
    _tamper(cell)
    doc = ready(cell)
    assert doc["next"] == "manifest_invalid", doc["next"]
    assert doc["blocked_by"] == "manifest_signature"
    assert doc["approvers"]["problem"] == "failed"
    # A provisional phone reads only the steps, itself and the robot's name (RS2-17): next.
    assert ready(cell, got["bearer"])["next"] == "manifest_invalid"


def test_a_hold_still_comes_first_in_ready(cell: SimpleNamespace) -> None:
    _tamper(cell)
    assert console(cell).post("/v1/hold", json={}).status_code == 200
    doc = ready(cell)
    assert doc["next"] == "hold_latched" and doc["blocked_by"] == "hold_latched"


@pytest.mark.parametrize("had_envelope", [True, False])
def test_the_live_check_signs_no_envelope_from_a_manifest_that_does_not_verify(
    cell: SimpleNamespace, had_envelope: bool
) -> None:
    env = cell.root / ".robot-gate" / "envelope.json"
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    assert env.is_file()
    if not had_envelope:
        env.unlink()
    before = env.read_bytes() if had_envelope else None
    got = pair_phone(cell, cell.phone)  # an approver's phone (its key is pinned)
    _tamper(cell)
    for client, headers in ((console(cell), {}), (cell.client, bearer(got["bearer"]))):
        r = client.post("/v1/check", json={"live": True}, headers=headers)
        body = r.json()
        if headers:
            # The phone's key cannot be read as pinned from a ROBOT.md that does not verify, so
            # its check is refused before it runs (RS2-06).
            assert r.status_code == 403 and body["code"] == "DEVICE_SCOPE_DENIED", body
        else:
            assert body.get("passed") is False, body
            s1 = next(s for s in body["stages"] if s["name"] == "manifest_provenance")
            assert s1["passed"] is False and any("signature" in f for f in s1["failures"]), s1
        if had_envelope:
            assert env.read_bytes() == before
        else:
            assert not env.exists()


# --- RS1-02 / RS1-V01 / RS4-V01 (gate half): atomic, locked, safe first ------------------------


def _signer_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(_path: Any) -> Any:
        raise RuntimeError("signer broken")

    monkeypatch.setattr(pqsig, "load_signing_key", broken)


def test_a_signing_failure_leaves_robot_md_as_it_was(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    got = _waiting_phone(cell)
    before = _md(cell).read_bytes()
    with monkeypatch.context() as m:
        _signer_fails(m)
        r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "ENROLLMENT_REFUSED"
    assert "ROBOT.md was not changed" in r.json()["reason"]
    assert "signer broken" not in r.text and str(cell.root) not in r.text
    assert _md(cell).read_bytes() == before and _sig_ok(cell)
    doc = ready(cell)
    assert doc["approvers"]["count"] == 2 and doc["approvers"]["problem"] is None
    # The retry after the fault works.
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200 and r.json()["enrolled"] is True, r.text
    assert ready(cell)["approvers"]["count"] == 3


def test_a_signer_fault_while_armed_leaves_a_signed_robot_md(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """RS1-V01: the cell was left armed with an unsigned ROBOT.md."""
    _armed_at_l1(cell)
    got = _waiting_phone(cell)
    before = _md(cell).read_bytes()
    with monkeypatch.context() as m:
        _signer_fails(m)
        r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 409, r.text
    assert _md(cell).read_bytes() == before and _sig_ok(cell)
    assert ready(cell)["approvers"]["problem"] is None


def test_the_cell_is_made_safe_before_the_write(cell: SimpleNamespace) -> None:
    """A write that fails (here: no temporary file can be made beside ROBOT.md) leaves ROBOT.md
    as it was, and the cell was already disarmed, at L0 and without a statement."""
    _armed_at_l1(cell)
    got = _waiting_phone(cell)
    before = _md(cell).read_bytes()
    os.chmod(cell.root, 0o555)
    try:
        r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    finally:
        os.chmod(cell.root, 0o755)
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "ENROLLMENT_REFUSED"
    assert "ROBOT.md was not changed" in r.json()["reason"]
    assert _md(cell).read_bytes() == before and _sig_ok(cell)
    assert cell.runtime.mode == "sim"
    doc = ready(cell)
    assert doc["tier"] == "L0_OBSERVE"
    assert doc["estop"]["statement"]["current"] is False


def test_enrollment_waits_for_the_manifest_lock(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(manifest_mod, "MANIFEST_LOCK_WAIT_S", 0.2, raising=False)
    got = _waiting_phone(cell)
    before = _md(cell).read_bytes()
    held = _HeldManifestLock(cell.root)
    try:
        r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    finally:
        held.release()
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "ENROLLMENT_REFUSED"
    assert "ROBOT.md was not changed" in r.json()["reason"]
    assert _md(cell).read_bytes() == before
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200 and r.json()["enrolled"] is True, r.text


def test_robot_gate_sign_takes_the_manifest_lock(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    monkeypatch.setattr(manifest_mod, "MANIFEST_LOCK_WAIT_S", 0.2, raising=False)
    before = _tamper(cell)
    held = _HeldManifestLock(cell.root)
    try:
        rc = cli.main(["sign", "--dir", str(cell.root)])
    finally:
        held.release()
    assert rc == 2
    assert "Nothing was changed" in capsys.readouterr().err
    assert _md(cell).read_bytes() == before


def test_robot_gate_sign_writes_atomically(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    before = _tamper(cell)

    def no_fsync(_fd: int) -> None:
        raise OSError(5, "Input/output error")

    with monkeypatch.context() as m:
        m.setattr(os, "fsync", no_fsync)
        rc = cli.main(["sign", "--dir", str(cell.root)])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Nothing was changed" in err and "Traceback" not in err
    assert _md(cell).read_bytes() == before
    assert not [p.name for p in cell.root.iterdir() if p.name.startswith(".ROBOT.md")]


def test_robot_gate_sign_still_signs_what_is_there(cell: SimpleNamespace) -> None:
    _tamper(cell)
    assert cli.main(["sign", "--dir", str(cell.root)]) == 0
    assert _sig_ok(cell)
    assert "max_contact_force_n: 999.0" in _md(cell).read_text(encoding="utf-8")


def test_sign_manifest_is_atomic(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """The library call the other commands use (init, scaffolds) writes the same way: a write
    that fails leaves ROBOT.md as it was and no temporary file."""
    before = _tamper(cell)
    key = cell.root / cell.cfg.private_key_path

    def no_fsync(_fd: int) -> None:
        raise OSError(5, "Input/output error")

    with monkeypatch.context() as m:
        m.setattr(os, "fsync", no_fsync)
        with pytest.raises(manifest_mod.ManifestWriteError) as err:
            manifest_mod.sign_manifest(_md(cell), key, cell.cfg.signing_kid)
    assert str(cell.root) not in str(err.value)
    assert _md(cell).read_bytes() == before
    assert not [p.name for p in cell.root.iterdir() if p.name.startswith(".ROBOT.md")]
    manifest_mod.sign_manifest(_md(cell), key, cell.cfg.signing_kid)
    assert _sig_ok(cell)


def test_the_manifest_lock_is_one_lock_across_processes(cell: SimpleNamespace) -> None:
    """manifest_lock() and another process's flock on .robot-gate/manifest.lock exclude each
    other, and a thread that holds manifest_lock() may take it again."""
    held = _HeldManifestLock(cell.root)
    try:
        with pytest.raises(TimeoutError):
            with manifest_mod.manifest_lock(cell.root, timeout_s=0.2):
                pass
    finally:
        held.release()
    with manifest_mod.manifest_lock(cell.root, timeout_s=0.2):
        with manifest_mod.manifest_lock(cell.root, timeout_s=0.2):
            fd = os.open(cell.root / MANIFEST_LOCK_REL, os.O_RDWR)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
