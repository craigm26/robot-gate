"""An unreadable check lock file is a plain refusal, never a 500 (RS2-09).

A check lock file the gate cannot open (left by a check run as another user, or replaced by
something that is not a file) answers 503 ``CHECK_LOCK_UNAVAILABLE`` on ``/v1/check`` and
``/v1/snapshot``, in fixed words without paths. A stale lock file that nobody holds is fine.
"""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from robot_gate.gate import CHECK_LOCK_REL, check_single_flight  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK  # noqa: E402
from test_ready import console, ready  # noqa: E402

needs_non_root = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root opens any file")


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _lock(cell: SimpleNamespace) -> Path:
    p = cell.root / CHECK_LOCK_REL
    p.parent.mkdir(exist_ok=True)
    return p


def _client(cell: SimpleNamespace) -> TestClient:
    return TestClient(cell.app, client=LOOPBACK, raise_server_exceptions=False)


def _assert_plain_503(cell: SimpleNamespace, r: object) -> None:
    assert r.status_code == 503, r.text  # type: ignore[attr-defined]
    body = r.json()  # type: ignore[attr-defined]
    assert body["code"] == "CHECK_LOCK_UNAVAILABLE"
    assert str(cell.root) not in r.text and "Errno" not in r.text and "check.lock" not in r.text  # type: ignore[attr-defined]


def test_a_stale_lock_file_nobody_holds_is_fine(cell: SimpleNamespace) -> None:
    _lock(cell).write_text("", encoding="utf-8")
    r = console(cell).post("/v1/check", json={"live": True})
    assert r.status_code == 200, r.text


@needs_non_root
def test_an_unreadable_lock_file_is_a_503_on_check_and_snapshot(cell: SimpleNamespace) -> None:
    lock = _lock(cell)
    lock.write_text("", encoding="utf-8")
    os.chmod(lock, 0)
    try:
        c = _client(cell)
        _assert_plain_503(cell, c.post("/v1/check", json={"live": True}))
        _assert_plain_503(cell, c.post("/v1/snapshot", json={"live": True}))
        doc = ready(cell)
        assert doc["live_check"]["running"] is False
    finally:
        os.chmod(lock, 0o600)
    assert console(cell).post("/v1/check", json={"live": True}).status_code == 200


def test_a_lock_path_that_is_not_a_file_is_a_503(cell: SimpleNamespace) -> None:
    _lock(cell).mkdir()
    _assert_plain_503(cell, _client(cell).post("/v1/check", json={"live": True}))


def test_the_lock_helper_raises_its_own_error(tmp_path: Path) -> None:
    from robot_gate.gate import CheckLockUnavailable

    (tmp_path / CHECK_LOCK_REL).parent.mkdir(parents=True)
    (tmp_path / CHECK_LOCK_REL).mkdir()
    with pytest.raises(CheckLockUnavailable) as err:
        with check_single_flight(tmp_path, wait=False):
            pass
    assert str(tmp_path) not in str(err.value)
    assert isinstance(err.value, OSError)
