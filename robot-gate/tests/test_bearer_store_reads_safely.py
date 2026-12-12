"""The gate's device bearer store re-reads its file safely.

The store reads the file again when it changes (so the gate, the phone link and older commands
share one record). A file replaced by something that is not a regular file (a FIFO, a folder)
or by a file too large to be one the gate wrote is never read: the store keeps what it holds and
never blocks. A subclass that supplies its own records (the phone link's parsed copy) never
opens the file itself.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from robot_gate.device_auth import DeviceBearerStore


def _store(tmp_path: Path) -> tuple[DeviceBearerStore, str, Path]:
    path = tmp_path / ".robot-gate" / "device_bearers.json"
    store = DeviceBearerStore(path)
    _rec, token = store.issue(label="iPhone", kind="phone")
    return store, token, path


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
def test_a_fifo_in_place_of_the_file_never_blocks(tmp_path: Path) -> None:
    store, token, path = _store(tmp_path)
    os.unlink(path)
    os.mkfifo(path, 0o600)
    out: list[object] = []
    t = threading.Thread(target=lambda: out.append(store.verify(token)), daemon=True)
    t.start()
    t.join(5)
    try:
        assert not t.is_alive(), "verify blocked on a FIFO"
        assert out and out[0] is not None  # what the store held still counts
    finally:
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass
        os.unlink(path)


def test_a_folder_or_a_huge_file_is_not_read(tmp_path: Path) -> None:
    store, token, path = _store(tmp_path)
    os.unlink(path)
    path.mkdir()
    assert store.verify(token) is not None
    path.rmdir()
    with open(path, "wb") as fh:
        fh.truncate(DeviceBearerStore.MAX_FILE_BYTES + 1)
    assert store.verify(token) is not None
    assert DeviceBearerStore(path, read_only=True).verify(token) is None


def test_a_subclass_that_supplies_its_records_never_opens_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store, token, path = _store(tmp_path)
    text = path.read_text(encoding="utf-8")

    class _Text:
        def exists(self) -> bool:
            return True

        def read_text(self, encoding: str = "utf-8") -> str:
            return text

    class Parsed(DeviceBearerStore):
        def _load(self) -> None:
            real = self.path
            self.path = _Text()  # type: ignore[assignment]
            try:
                super()._load()
            finally:
                self.path = real

    parsed = Parsed(path)
    assert parsed.verify(token) is not None

    def no_file(*_a: object, **_k: object) -> None:
        raise AssertionError("file access")

    monkeypatch.setattr(os, "stat", no_file)
    monkeypatch.setattr(os, "open", no_file)
    assert parsed.verify(token) is not None
