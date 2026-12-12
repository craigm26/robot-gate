"""robot-gate 0.9.0 device_auth additions: pairing id and provisional bearers on device records,
the live check's device scope, the one clear-token path list, and the phone link's key in the
secret checks.

Temporary folders and made-up tokens only. No test here builds a gate on a real runtime folder:
the conftest gives every test its own XDG_RUNTIME_DIR.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from robot_gate import device_auth
from robot_gate.device_auth import (
    CLEAR_TOKEN_FILE_NAME,
    DeviceBearerStore,
    clear_token_paths,
    gate_secret_paths,
    phone_link_secret_paths,
    provisional_allows,
    required_scope,
    verify_device_bearer_file,
)
from robot_gate.secret_modes import loose_secret_paths


def test_live_check_needs_the_propose_scope() -> None:
    assert required_scope("POST", "/v1/check") == "propose"
    assert "propose" in device_auth.DEVICE_KIND_SCOPES["phone"]
    assert "propose" not in device_auth.DEVICE_KIND_SCOPES["watch"]


def test_provisional_bearer_is_allowed_only_the_ready_read() -> None:
    assert provisional_allows("GET", "/v1/ready")
    assert provisional_allows("get", "/v1/ready")
    for method, path in (
        ("GET", "/v1/status"),
        ("POST", "/v1/ready"),
        ("POST", "/v1/check"),
        ("POST", "/v1/plan/dry-run"),
        ("POST", "/v1/trust/demote"),
        ("POST", "/v1/hold"),
    ):
        assert not provisional_allows(method, path), (method, path)


def test_device_record_carries_pairing_id_and_provisional(tmp_path: Path) -> None:
    store = DeviceBearerStore(tmp_path / "device_bearers.json")
    rec, tok = store.issue(label="Phone", kind="phone", pairing_id="pair-0123456789ab", provisional=True)
    view = rec.public_view()
    assert view["pairing_id"] == "pair-0123456789ab" and view["provisional"] is True
    assert view["principal_id"] is None
    assert "token_sha256" not in view
    on_disk = json.loads((tmp_path / "device_bearers.json").read_text())["devices"][0]
    assert on_disk["pairing_id"] == "pair-0123456789ab" and on_disk["provisional"] is True
    # A fresh store (another process, e.g. the phone link) sees the same facts.
    again = verify_device_bearer_file(tmp_path / "device_bearers.json", tok)
    assert again is not None and again.provisional is True and again.pairing_id == "pair-0123456789ab"
    assert store.provisional_device_ids() == [rec.device_id]

    full = store.confirm(rec.device_id, "approver-x")
    assert full is not None and full.provisional is False and full.principal_id == "approver-x"
    assert store.provisional_device_ids() == []
    reread = DeviceBearerStore(tmp_path / "device_bearers.json").verify(tok)
    assert reread is not None and reread.provisional is False and reread.principal_id == "approver-x"


def test_confirm_refuses_a_revoked_or_unknown_device(tmp_path: Path) -> None:
    store = DeviceBearerStore(tmp_path / "b.json")
    rec, _tok = store.issue(label="Phone", provisional=True)
    store.revoke(rec.device_id, reason="test")
    assert store.confirm(rec.device_id, "p") is None
    assert store.confirm("dev-nope", "p") is None
    assert store.provisional_device_ids() == []


def test_default_issue_is_full_and_old_files_load_as_full(tmp_path: Path) -> None:
    store = DeviceBearerStore(tmp_path / "b.json")
    rec, _ = store.issue(label="Phone")
    assert rec.provisional is False and rec.pairing_id is None
    # A 0.8.0 file: no pairing_id, no provisional member.
    old = {
        "schema": device_auth.DEVICE_BEARERS_SCHEMA,
        "devices": [
            {
                "device_id": "dev-000000000001",
                "label": "old phone",
                "kind": "phone",
                "scopes": ["read", "propose"],
                "token_sha256": "00" * 32,
                "issued_at_utc": "2026-12-01T00:00:00Z",
                "revoked": False,
                "principal_id": "approver-old",
            }
        ],
    }
    (tmp_path / "old.json").write_text(json.dumps(old))
    loaded = DeviceBearerStore(tmp_path / "old.json").devices()
    assert loaded[0]["provisional"] is False and loaded[0]["pairing_id"] is None
    # A non-boolean "provisional" is not read as true or as false by accident: only `true` counts.
    old["devices"][0]["provisional"] = "yes"
    (tmp_path / "odd.json").write_text(json.dumps(old))
    assert DeviceBearerStore(tmp_path / "odd.json").devices()[0]["provisional"] is False


def test_clear_token_paths_order_and_no_file_access(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import tempfile

    uid = str(os.getuid())
    with_xdg = clear_token_paths({"XDG_RUNTIME_DIR": str(tmp_path)})
    assert with_xdg[0] == tmp_path / CLEAR_TOKEN_FILE_NAME
    assert with_xdg[-1] == Path(tempfile.gettempdir()) / f"graft-clear-{uid}.token"
    assert len(with_xdg) == 2
    without = clear_token_paths({})
    assert without[0] == Path("/run/user") / uid / CLEAR_TOKEN_FILE_NAME
    assert without[-1] == with_xdg[-1]
    # It returns paths only: nothing is created in the folder it names.
    assert list(tmp_path.iterdir()) == []
    # The default reads this process's environment.
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "rt"))
    assert clear_token_paths()[0] == tmp_path / "rt" / CLEAR_TOKEN_FILE_NAME


def test_the_gate_writes_its_clear_token_to_the_first_listed_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate.server import _write_ephemeral_clear_token

    rt = tmp_path / "runtime"
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
    written = _write_ephemeral_clear_token("made-up-token-for-test")
    assert written == clear_token_paths()[0]
    assert written.parent == rt
    assert (written.stat().st_mode & 0o777) == 0o600


def test_gate_secret_paths_list_the_phone_link_key_and_every_clear_token_path(tmp_path: Path) -> None:
    cfg = SimpleNamespace(private_key_path=None)
    paths = gate_secret_paths(tmp_path, cfg)
    for p in phone_link_secret_paths(tmp_path):
        assert p in paths
    assert tmp_path / ".robot-gate" / "phone" / "key.pem" in paths
    for p in clear_token_paths():
        assert p in paths


def test_loose_phone_link_key_and_folder_are_reported(tmp_path: Path) -> None:
    pdir = tmp_path / ".robot-gate" / "phone"
    pdir.mkdir(parents=True)
    os.chmod(tmp_path / ".robot-gate", 0o700)
    os.chmod(pdir, 0o755)
    key = pdir / "key.pem"
    key.write_text("made-up key text for a mode test\n")
    os.chmod(key, 0o644)
    found = {(str(lp.path), lp.kind): lp.fix for lp in loose_secret_paths(tmp_path, None)}
    assert found[(str(pdir), "folder")] == f"chmod 700 {pdir}"
    assert found[(str(key), "file")] == f"chmod 600 {key}"
    os.chmod(pdir, 0o700)
    os.chmod(key, 0o600)
    assert not [lp for lp in loose_secret_paths(tmp_path, None) if "phone" in str(lp.path)]


def test_confirm_records_the_key_before_the_bearer_is_full(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A reader that holds the record while confirm() runs never sees a full bearer with no recorded
    key: the provisional flag is the last thing to change."""
    store = DeviceBearerStore(tmp_path / "device_bearers.json")
    rec, _tok = store.issue(label="Test iPhone", kind="phone", pairing_id="pair-1", provisional=True)
    seen: list[tuple[str | None, str | None]] = []
    real = device_auth.DeviceRecord.__setattr__

    def spy(self: device_auth.DeviceRecord, name: str, value: object) -> None:
        if name == "provisional" and value is False:
            seen.append((self.principal_id, self.approver_fingerprint))
        real(self, name, value)

    monkeypatch.setattr(device_auth.DeviceRecord, "__setattr__", spy)
    out = store.confirm(rec.device_id, "approver-1", approver_fingerprint="ab12" * 16)
    assert seen == [("approver-1", "ab12" * 16)]
    assert out is not None and out.provisional is False and out.approver_fingerprint == "ab12" * 16
