"""Deterministic change fingerprinting across robot manifests, hardware profiles, and skills.

Any 1-byte change to ROBOT.md, gate.yaml, hardware_profile.json, or watched skill/policy
files changes the workspace fingerprint and invalidates the prior gate receipt.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class WorkspaceFingerprint:
    digest: str
    files: dict[str, str]

    def diff(self, previous: WorkspaceFingerprint | None) -> dict[str, list[str]]:
        if previous is None:
            return {"added": sorted(self.files), "removed": [], "changed": []}
        added = sorted(k for k in self.files if k not in previous.files)
        removed = sorted(k for k in previous.files if k not in self.files)
        changed = sorted(
            k for k in self.files if k in previous.files and self.files[k] != previous.files[k]
        )
        return {"added": added, "removed": removed, "changed": changed}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_fingerprint(
    root: Path,
    watched_paths: Iterable[Path],
) -> WorkspaceFingerprint:
    root_resolved = root.resolve()
    file_hashes: dict[str, str] = {}
    for raw_p in watched_paths:
        p = raw_p if raw_p.is_absolute() else (root_resolved / raw_p)
        if not p.exists():
            continue
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and "__pycache__" not in child.parts:
                    rel = child.resolve().relative_to(root_resolved).as_posix()
                    file_hashes[rel] = sha256_file(child)
        elif p.is_file():
            try:
                rel = p.resolve().relative_to(root_resolved).as_posix()
            except ValueError:
                rel = str(p.resolve())
            file_hashes[rel] = sha256_file(p)

    canonical = json.dumps(file_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return WorkspaceFingerprint(digest=digest, files=file_hashes)
