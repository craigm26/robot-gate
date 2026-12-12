"""What the manifest writer writes, the gate reads back the same (RS1-03, RS4-15, RS1-12).

- Every text value the gate adds to ROBOT.md (an approver entry, an E-stop device) is written
  quoted, so YAML 1.1 (the gate's reader) and YAML 1.2 (ruamel, robot-md) read the same string:
  ``no``, ``on``, ``NO``, ``12:30``, ``1:20`` stay strings.
- Before anything is signed, the new text is read with the gate's own reader and the change is
  refused unless the file reads back as the old one plus exactly the new entry.
- ``principal_id`` is ``[A-Za-z0-9._:@+-]{1,128}``; labels and locations are printable and
  short; this is checked at the door, with or without robot-md installed.
"""

from __future__ import annotations

import base64
import copy
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone  # noqa: E402
from robot_gate import pairing  # noqa: E402
from robot_gate.manifest import _parse_yaml_body, _strip_sig_footer  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import _enroll  # noqa: E402
from test_ready import pair_phone, ready  # noqa: E402

TRICKY = ["no", "on", "NO", "Off", "yes", "12:30", "1:20", "190:20:30", "0o17", "1e3", "null", "~", "2026-12-11"]


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _gate_read(text: str) -> dict[str, Any]:
    body, _, _ = _strip_sig_footer(text)
    return _parse_yaml_body(body)


def _entry(principal: str = "approver-x", label: str = "HearAura iPhone") -> dict[str, str]:
    return {
        "principal_id": principal,
        "ed25519_pub": base64.b64encode(bytes(range(32))).decode(),
        "pq_pub_sha256": "1" * 64,
        "purpose": "hitl_approver",
        "key_storage": "secure_enclave",
        "device_label": label,
    }


@pytest.mark.parametrize("shape", ["frontmatter", "plain"])
@pytest.mark.parametrize("value", TRICKY)
def test_an_approver_entry_reads_back_as_strings(cell: SimpleNamespace, shape: str, value: str) -> None:
    text = (cell.root / cell.cfg.manifest_path).read_text(encoding="utf-8")
    if shape == "plain":
        body, _, _ = _strip_sig_footer(text)
        text = body.split("---", 2)[1] if body.startswith("---") else body
    label = value
    principal = value if pairing.PRINCIPAL_ID_RE.match(value) else "approver-x"
    new = pairing.add_approver_to_manifest_text(text, _entry(principal, label))
    listed = _gate_read(new)["safety"]["hitl_approvers"]
    got = next(e for e in listed if e.get("ed25519_pub") == _entry()["ed25519_pub"])
    assert got == _entry(principal, label)


@pytest.mark.parametrize("value", TRICKY)
def test_an_estop_device_reads_back_as_strings(cell: SimpleNamespace, value: str) -> None:
    text = (cell.root / cell.cfg.manifest_path).read_text(encoding="utf-8")
    new, dev_id = pairing.add_estop_device_to_manifest_text(text, label=value, location=value)
    devices = _gate_read(new)["safety"]["estop"]["devices"]
    got = next(d for d in devices if d.get("id") == dev_id)
    assert got == {"id": dev_id, "label": value, "location": value}


def test_the_rest_of_the_file_reads_back_unchanged(cell: SimpleNamespace) -> None:
    text = (cell.root / cell.cfg.manifest_path).read_text(encoding="utf-8")
    old = _gate_read(text)
    new = _gate_read(pairing.add_approver_to_manifest_text(text, _entry()))
    expected = copy.deepcopy(old)
    expected["safety"]["hitl_approvers"].append(_entry())
    assert new == expected


def test_a_writer_that_would_change_the_meaning_is_refused(monkeypatch: pytest.MonkeyPatch, cell: SimpleNamespace) -> None:
    """The read-back check stands on its own: a writer that drops the quotes is caught."""
    text = (cell.root / cell.cfg.manifest_path).read_text(encoding="utf-8")
    monkeypatch.setattr(pairing, "_quoted", lambda v: v)
    if pairing._round_trip_yaml() is None:
        pytest.skip("PyYAML alone always quotes these")
    with pytest.raises(ValueError, match="read back"):
        pairing.add_estop_device_to_manifest_text(text, label="no", location="12:30")


@pytest.mark.parametrize(
    "principal",
    ["", "a" * 129, "has space", "line\nbreak", "esc\x1b[31m", "semi;colon", "ünïcode", "quote\"s", "slash/x"],
)
def test_a_bad_principal_is_refused_at_the_door(principal: str) -> None:
    phone = Phone("approver-phone-9")
    payload = phone.enrollment()
    payload["principal_id"] = principal
    with pytest.raises(ValueError):
        pairing.entry_from_enrollment(payload)


@pytest.mark.parametrize("label", ["", "x" * 65, "tab\there", "nl\nx", "bidi\u202eevil", "nbsp\u00a0x"])
def test_a_bad_device_label_is_refused_at_the_door(label: str) -> None:
    phone = Phone("approver-phone-9")
    payload = phone.enrollment()
    payload["device_label"] = label
    with pytest.raises(ValueError):
        pairing.entry_from_enrollment(payload)


def test_the_checks_hold_without_robot_md(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins

    real_import = builtins.__import__

    def no_robot_md(name: str, *a: Any, **kw: Any) -> Any:
        if name.startswith("robot_md"):
            raise ImportError("robot_md hidden for this test")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_robot_md)
    phone = Phone("approver-phone-9")
    payload = phone.enrollment()
    payload["principal_id"] = "p" * 5000
    with pytest.raises(ValueError):
        pairing.entry_from_enrollment(payload)
    payload = phone.enrollment()
    payload["device_label"] = "esc\x1b[2J"
    with pytest.raises(ValueError):
        pairing.entry_from_enrollment(payload)


def test_a_phone_named_no_pairs_and_its_approvals_still_read(cell: SimpleNamespace) -> None:
    """Reviewer case: a phone with principal ``no`` pairs and its code is typed; every
    approval at the cell must still read."""
    got = pair_phone(cell, Phone("no"), confirm=False)
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200, r.text
    doc = ready(cell)
    assert doc["approvers"]["problem"] is None and doc["approvers"]["count"] == 3
    assert "no" in [a["principal_id"] for a in doc["approvers"]["list"]]


def test_a_device_label_with_control_characters_is_refused_at_pair_complete(cell: SimpleNamespace) -> None:
    from test_pairing_v2 import _begin

    begun = _begin(cell)
    phone = Phone("approver-phone-9")
    got = phone.pair_with_link(cell.client, begun["link"], device_label="evil\x1b[2Jname")
    assert got["status"] == 422, got
    assert all("\x1b" not in d["label"] for d in cell.runtime.device_bearers.devices())


@pytest.mark.parametrize("label", ["evil\x1b[2Jname", "bidi\u202ex", "nl\nx"])
def test_the_device_record_label_is_checked(cell: SimpleNamespace, label: str) -> None:
    with pytest.raises(ValueError):
        cell.runtime.device_bearers.issue(label=label, kind="phone", principal_id=None, pairing_id="p", provisional=True)
    rec, _tok = cell.runtime.device_bearers.issue(label="y" * 80, kind="phone", pairing_id="p", provisional=True)
    assert rec.label == "y" * 64


@pytest.mark.parametrize("value", ["no", "NO", "12:30", "1:20", "on"])
def test_the_pyyaml_writer_reads_back_the_same(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    import sys

    for name in ("robot_md", "robot_md.approval", "ruamel", "ruamel.yaml"):
        monkeypatch.setitem(sys.modules, name, None)
    text = (cell.root / cell.cfg.manifest_path).read_text(encoding="utf-8")
    new, dev_id = pairing.add_estop_device_to_manifest_text(text, label=value, location=value)
    got = next(d for d in _gate_read(new)["safety"]["estop"]["devices"] if d.get("id") == dev_id)
    assert got == {"id": dev_id, "label": value, "location": value}
    new = pairing.add_approver_to_manifest_text(text, _entry("approver-x", value))
    got = next(e for e in _gate_read(new)["safety"]["hitl_approvers"] if e.get("principal_id") == "approver-x")
    assert got == _entry("approver-x", value)
