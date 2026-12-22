"""/v1/ready never says "confirmed, not an approver" just after a good enrollment (AV6-01).

``ready()`` holds no lock. An enrollment that lands while it runs must never give one reply with
``provisional: false, approver: false``: the device's own state (provisional, waiting) is read
first, and the approvers after it, so a phone that reads as confirmed is judged against approvers
read later. The enrollment is made to land between the reads with a hook; nothing else changes.

Temp cells, throwaway keys. robot-gate is a software check (0 PL/SIL).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import _begin  # noqa: E402
from test_ready import ready  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def test_an_enrollment_landing_during_a_ready_read_never_reads_as_not_an_approver(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = cell.runtime
    got = Phone("approver-race").pair_with_link(cell.client, _begin(cell)["link"])
    assert got["status"] == 200, got
    real = rt._ready_approvers
    landed: dict[str, Any] = {}

    def approvers_then_enrollment() -> dict[str, Any]:
        out = real()
        if not landed:
            # The enrollment lands right after this read of the approvers.
            landed["reply"] = rt.enroll_approver(
                pairing_id=got["pairing_id"], operator="robot", match_code=got["match_code"]
            )
        return out

    monkeypatch.setattr(rt, "_ready_approvers", approvers_then_enrollment)
    token = got["bearer"]
    device = rt.device_bearers.verify(token)
    doc = rt.ready(token)
    ok, body = landed["reply"]
    assert ok is True and body["enrolled"] is True, body
    phone = doc["phone"]
    assert phone["device_id"] == device.device_id
    # One of the two truthful answers: still waiting, or an approver. Never both false.
    assert not (phone["provisional"] is False and phone["approver"] is False), phone
    if phone["provisional"] is True:
        # The reply agrees with itself: a phone that reads as provisional gets the short view.
        assert set(doc) == {"schema", "ts_ms", "robot", "phone", "steps", "next", "glance"}, sorted(doc)
    monkeypatch.undo()
    assert ready(cell, token)["phone"] == {"device_id": device.device_id, "provisional": False, "approver": True}
