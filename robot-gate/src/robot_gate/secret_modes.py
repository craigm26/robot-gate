"""Folder and file modes for the gate's secrets.

The gate keeps its signing key, TLS key and cell memory under ``.robot-gate/``.
A secret file's own mode (0600) protects nothing when its folder lets another
user replace the file, so the folders matter as much as the files:

* ``.robot-gate/keys``, ``.robot-gate/tls``, ``.robot-gate/memory``,
  ``.robot-gate/phone`` (the phone link's key) and the folder of a configured
  private key outside the cell: owner only (0700).
* ``.robot-gate`` itself: no write for group or others.
* Secret files: owner only (0600); see ``device_auth.gate_secret_paths``.

The gate creates these folders 0700 (:func:`make_private_dir`). ``serve``
warns about a loose folder and still starts in this release;
:func:`loose_secret_paths` reports folders and files together so a command
that opens the gate to phones can refuse, or fix them, first.

Host configuration with no safety rating (0 PL/SIL).
"""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Folders that hold secrets: no group or other bit at all.
PRIVATE_DIRS_REL = (".robot-gate/keys", ".robot-gate/tls", ".robot-gate/memory", ".robot-gate/phone")
#: The state folder: group and others must not be able to write (add, remove or rename) in it.
STATE_DIR_REL = ".robot-gate"


@dataclass(frozen=True)
class LoosePath:
    """A secret folder or file that its group or others can reach."""

    path: Path
    kind: str  # "folder" or "file"
    mode: int
    fix: str  # the exact command that fixes it

    def message(self) -> str:
        who = "group or others"
        return (
            f"secret {self.kind} {self.path} is open to {who} (mode {self.mode:04o}); "
            f"fix it with: {self.fix}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {"path": str(self.path), "kind": self.kind, "mode": f"{self.mode:04o}", "fix": self.fix}


def _make_parents(path: Path) -> None:
    """Create the missing parents of ``path`` with the process umask, as before, except that a
    ``.robot-gate`` folder created here never has group or other write."""
    missing: list[Path] = []
    p = path.parent
    while not p.exists() and not p.is_symlink() and p != p.parent:
        missing.append(p)
        p = p.parent
    for folder in reversed(missing):
        try:
            folder.mkdir()
        except FileExistsError:
            continue
        if folder.name == STATE_DIR_REL:
            try:
                os.chmod(folder, stat.S_IMODE(folder.stat().st_mode) & ~0o022)
            except OSError:
                pass


def make_state_dir(root: Path) -> Path:
    """Create the cell's ``.robot-gate`` folder without group or other write, whatever the
    umask. An existing folder is left as it is (reported by :func:`loose_secret_paths`)."""
    path = Path(root) / STATE_DIR_REL
    if path.exists() or path.is_symlink():
        return path
    _make_parents(path)
    try:
        path.mkdir()
    except FileExistsError:
        return path
    os.chmod(path, stat.S_IMODE(path.stat().st_mode) & ~0o022)
    return path


def make_private_dir(path: Path) -> Path:
    """Create ``path`` (and missing parents) with the new folder itself 0700.

    Parents are created with the process umask, as before, except a ``.robot-gate`` parent,
    which never gets group or other write. An existing folder (or a link) is left as it is:
    :func:`loose_secret_paths` and :func:`linked_secret_folders` report it instead of
    changing it silently.
    """
    path = Path(path)
    if path.is_dir() or path.is_symlink():
        return path
    _make_parents(path)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        return path
    # mkdir's mode is masked by the umask; set it exactly.
    os.chmod(path, 0o700)
    return path


def _real(path: Path) -> str:
    """``os.path.realpath`` that never raises (a link loop gives the path as it is)."""
    try:
        return os.path.realpath(path)
    except (OSError, ValueError, RuntimeError):
        return str(path)


def secret_folders(root: Path, config: Any = None) -> list[tuple[Path, int]]:
    """(folder, forbidden mode bits) for every folder that holds the gate's secrets."""
    root = Path(root)
    out: list[tuple[Path, int]] = [(root / rel, 0o077) for rel in PRIVATE_DIRS_REL]
    out.append((root / STATE_DIR_REL, 0o022))
    key_dir = _configured_key_dir(root, config)
    if key_dir is not None and all(_real(key_dir) != _real(p) for p, _ in out):
        # A key kept elsewhere: its folder must not let others replace the key.
        out.append((key_dir, 0o022))
    return out


def _configured_key_dir(root: Path, config: Any) -> Path | None:
    if config is None:
        return None
    try:
        from .gate import _resolve_signing_key_path

        key_path, _src = _resolve_signing_key_path(root, getattr(config, "private_key_path", None))
    except Exception:  # noqa: BLE001 - no key configured or not resolvable: nothing to check
        return None
    if key_path is None:
        return None
    return Path(key_path).parent


def _fix_for(path: Path, forbidden: int) -> str:
    return f"chmod 700 {path}" if forbidden == 0o077 else f"chmod go-w {path}"


def loose_secret_folders(root: Path, config: Any = None) -> list[LoosePath]:
    """Existing secret folders whose mode has a forbidden group or other bit.

    The sticky bit is no excuse: the folder is still reachable by others.
    """
    found: list[LoosePath] = []
    seen: set[Path] = set()
    for folder, forbidden in secret_folders(root, config):
        if folder in seen:
            continue
        seen.add(folder)
        try:
            st = folder.lstat()
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        mode = stat.S_IMODE(st.st_mode)
        if mode & forbidden:
            found.append(LoosePath(folder, "folder", mode, _fix_for(folder, forbidden)))
    return found


@dataclass(frozen=True)
class LinkedFolder:
    """A secret folder that is a symbolic link (or a link loop): the gate checks the modes of
    real folders only, so a link hides who can reach the secrets behind it."""

    path: Path
    target: str
    loop: bool

    def message(self) -> str:
        if self.loop:
            return (
                f"secret folder {self.path} is a symbolic link that points back to itself; "
                f"remove the link ({self.path}) and run the gate again"
            )
        return (
            f"secret folder {self.path} is a symbolic link to {self.target}; the gate checks "
            "only real folders. Replace the link with a real folder (mode 700) that holds the "
            "same files"
        )

    def to_dict(self) -> dict[str, Any]:
        return {"path": str(self.path), "target": self.target, "loop": self.loop}


def linked_secret_folders(root: Path, config: Any = None) -> list[LinkedFolder]:
    """Secret folders that are symbolic links, link loops included. Never raises."""
    found: list[LinkedFolder] = []
    try:
        folders = secret_folders(root, config)
    except Exception:  # noqa: BLE001 - a report, never a crash
        return found
    seen: set[Path] = set()
    for folder, _forbidden in folders:
        if folder in seen:
            continue
        seen.add(folder)
        try:
            if not folder.is_symlink():
                continue
        except OSError:
            continue
        try:
            os.stat(folder)
            loop = False
        except OSError as exc:
            loop = getattr(exc, "errno", None) == errno.ELOOP
        found.append(LinkedFolder(folder, _real(folder), loop))
    return found


def loose_secret_files(root: Path, config: Any = None) -> list[LoosePath]:
    """Existing secret files (``device_auth.gate_secret_paths``) open to group or others."""
    from .device_auth import gate_secret_paths

    found: list[LoosePath] = []
    seen: set[Path] = set()
    for p in gate_secret_paths(Path(root), config):
        if p is None:
            continue
        path = Path(p)
        if path in seen:
            continue
        seen.add(path)
        try:
            st = path.stat()
        except OSError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            found.append(LoosePath(path, "file", mode, f"chmod 600 {path}"))
    return found


def loose_secret_paths(root: Path, config: Any = None) -> list[LoosePath]:
    """Every secret folder and file open to group or others: folders first."""
    return [*loose_secret_folders(root, config), *loose_secret_files(root, config)]


__all__ = [
    "LinkedFolder",
    "LoosePath",
    "linked_secret_folders",
    "make_state_dir",
    "PRIVATE_DIRS_REL",
    "STATE_DIR_REL",
    "loose_secret_files",
    "loose_secret_folders",
    "loose_secret_paths",
    "make_private_dir",
    "secret_folders",
]
