"""The bench record: one signed JSON file per bench run.

It lists what was checked, what ran, every camera recording and every file
the run wrote, each with its SHA-256. The body is serialized as RFC 8785
canonical JSON and signed with Ed25519. Anyone can re-check a run directory
offline with ``robot-gate bench --verify DIR``: the signature must match and
every listed file must still hash to the recorded value.

The public key travels inside the record, so a valid signature proves the
directory has not changed since signing. Who signed it is a separate
question: pin the key you expect with ``--trusted-key``.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from robot_gate.bounded_bridge import canonical_json_bytes

RECORD_NAME = "bench-record.json"
RECORD_KIND = "graft.bench-record"
RECORD_FORMAT = "0.1"
NOTICE = (
    "Software record only, 0 PL/SIL credit. robot-gate is not an emergency stop and does not make a "
    "robot safe, certified or compliant. It runs alongside a hardwired emergency stop and a risk assessment."
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def list_files(run_dir: Path) -> dict[str, dict[str, Any]]:
    """Every regular file under run_dir except the record itself, with size and SHA-256."""
    out: dict[str, dict[str, Any]] = {}
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and not p.is_symlink() and p.name != RECORD_NAME:
            rel = p.relative_to(run_dir).as_posix()
            out[rel] = {"bytes": p.stat().st_size, "sha256": sha256_file(p)}
    return out


def load_or_create_key(
    path: Path | None, run_dir: Path
) -> tuple[Ed25519PrivateKey, str]:
    """Use the given Ed25519 PEM key, or make a one-off key for this run (kept out of the run dir)."""
    if path is not None:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key, "provided"
    return Ed25519PrivateKey.generate(), "one-off key made for this run"


def public_pem(key: Ed25519PublicKey) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def key_id(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def sign_record(
    body: dict[str, Any], key: Ed25519PrivateKey, key_origin: str
) -> dict[str, Any]:
    pub = key.public_key()
    sig = key.sign(canonical_json_bytes(body))
    return {
        **body,
        "signature": {
            "alg": "ed25519",
            "over": "RFC 8785 canonical JSON of this object without the signature field",
            "key_id": key_id(pub),
            "key_origin": key_origin,
            "public_key_pem": public_pem(pub),
            "value_b64": base64.b64encode(sig).decode("ascii"),
        },
    }


def write_record(
    run_dir: Path, body: dict[str, Any], key_path: Path | None = None
) -> dict[str, Any]:
    """Hash every file in run_dir into the body, sign it and write bench-record.json."""
    key, origin = load_or_create_key(key_path, run_dir)
    body = {
        **body,
        "kind": RECORD_KIND,
        "format": RECORD_FORMAT,
        "notice": NOTICE,
        "files": list_files(run_dir),
    }
    record = sign_record(body, key, origin)
    (run_dir / RECORD_NAME).write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n"
    )
    return record


def verify_dir(
    run_dir: Path, trusted_public_key: Path | None = None
) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Check the signature and every file hash. Returns (ok, findings, record)."""
    findings: list[str] = []
    path = run_dir / RECORD_NAME
    if not path.is_file():
        return False, [f"no {RECORD_NAME} in {run_dir}"], None
    try:
        record = json.loads(path.read_text())
    except ValueError as exc:
        return False, [f"{RECORD_NAME} is not valid JSON: {exc}"], None
    if record.get("kind") != RECORD_KIND:
        findings.append(f"unexpected kind {record.get('kind')!r}")
    sig = record.get("signature") or {}
    body = {k: v for k, v in record.items() if k != "signature"}
    try:
        pub = serialization.load_pem_public_key(
            str(sig.get("public_key_pem", "")).encode()
        )
        if not isinstance(pub, Ed25519PublicKey) or sig.get("alg") != "ed25519":
            raise ValueError("not an Ed25519 signature")
        pub.verify(
            base64.b64decode(sig.get("value_b64", "")), canonical_json_bytes(body)
        )
    except Exception as exc:  # noqa: BLE001 - any failure here means the signature does not hold
        findings.append(f"signature does not verify ({exc.__class__.__name__})")
        pub = None
    if pub is not None and trusted_public_key is not None:
        trusted = serialization.load_pem_public_key(trusted_public_key.read_bytes())
        if not isinstance(trusted, Ed25519PublicKey) or key_id(trusted) != key_id(pub):
            findings.append("signed with a different key than --trusted-key")
    listed = body.get("files") or {}
    for rel, meta in listed.items():
        p = run_dir / rel
        if not p.is_file():
            findings.append(f"missing file: {rel}")
        elif sha256_file(p) != meta.get("sha256"):
            findings.append(f"changed since signing: {rel}")
    for rel in list_files(run_dir):
        if rel not in listed:
            findings.append(f"not in the record (added after signing): {rel}")
    return not findings, findings, record
