"""Console pairing and approver enrollment (RG-5).

The flow (design 4.7):

1. A person at the cell opens the console and enters the clear token. The
   console asks the gate for a pairing session (``POST /v1/pair/begin``, loopback
   and clear token only) and shows its QR: gate URL, TLS pin, RURI, cell key id,
   a one-time code and an Auth QR session id. Valid 120 s, single use.
2. The phone scans it, makes its approver key behind Face ID, and sends the
   one-time code plus its enrollment payload (``POST /v1/pair/complete``). The
   gate issues the phone's per-device bearer (shown once) and holds the
   enrollment. Nothing is pinned yet.
3. The console shows the enrollment fingerprint. The person compares it with the
   one on the phone and confirms at the console with the clear token and
   ``tier: commission`` (``POST /v1/approvers/enroll``).
4. The gate writes the entry into ``safety.hitl_approvers``, re-signs ROBOT.md
   with the cell key, and drops the cell to L0 (disarmed).

The enrollment payload is robot-md's ``rcan-hitl-approver-enrollment/0.1``; the
fingerprint rule is the same: SHA-256 of the raw Ed25519 public key followed by
the raw SHA-256 of the ML-DSA-65 public key. When the ``robot_md`` package is
installed its parser and manifest writer are used (comments kept); otherwise the
same checks run here and the manifest is rewritten with PyYAML.

Software with no safety rating (0 PL/SIL); never a replacement for the hardwired
ISO 13850 emergency stop.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

ENROLLMENT_SCHEMA = "rcan-hitl-approver-enrollment/0.1"
PAIRING_QR_SCHEMA = "robot-gate.pairing/0.1"
APPROVER_PURPOSE = "hitl_approver"
ML_DSA_65_PUBLIC_KEY_BYTES = 1952
PAIRING_TTL_S = 120.0
ENROLLMENT_TTL_S = 600.0

#: RCAN approver ``key_storage`` vocabulary (rcan-spec HiTL approval assurance P1/P3),
#: plus ``x-`` values. robot-md's enrollment schema uses the same list.
KEY_STORAGE_VALUES = frozenset(
    {"software", "keychain-biometric-current-set", "secure-enclave", "tpm", "hsm", "hardware-token"}
)
_KEY_STORAGE_X_RE = re.compile(r"^x-[a-z0-9][a-z0-9-]{0,62}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class PairingError(Exception):
    def __init__(self, code: str, reason: str, status: int = 400) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason
        self.status = status


# --- Enrollment payload (same rules as robot-md) --------------------------------


def approver_fingerprint(ed25519_pub: bytes, pq_pub_sha256: str) -> str:
    if len(ed25519_pub) != 32:
        raise ValueError("ed25519_pub must be 32 bytes")
    pq = bytes.fromhex(pq_pub_sha256)
    if len(pq) != 32:
        raise ValueError("pq_pub_sha256 must be a SHA-256 hex digest")
    return hashlib.sha256(ed25519_pub + pq).hexdigest()


def format_fingerprint(fp: str) -> str:
    fp = fp.lower()
    return " ".join(fp[i : i + 4] for i in range(0, len(fp), 4))


def ed25519_jwk_thumbprint(ed25519_pub: bytes) -> str:
    x = base64.urlsafe_b64encode(ed25519_pub).rstrip(b"=").decode()
    jwk = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": x}, separators=(",", ":"))
    return base64.urlsafe_b64encode(hashlib.sha256(jwk.encode()).digest()).rstrip(b"=").decode()


def decode_enrollment(raw: Any) -> dict[str, Any]:
    """The payload as a dict: a dict, JSON text, or base64url JSON (decoded QR text)."""
    if isinstance(raw, dict):
        return dict(raw)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("enrollment payload is empty")
    text = raw.strip()
    if not text.startswith("{"):
        try:
            text = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            raise ValueError("enrollment payload is neither JSON nor base64url JSON") from None
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("enrollment payload must be a JSON object")
    return data


def entry_from_enrollment(payload: dict[str, Any]) -> tuple[dict[str, str], str]:
    """Check a payload; return (the ``safety.hitl_approvers`` entry, the fingerprint).

    Uses ``robot_md.approval.entry_from_enrollment`` when robot-md is installed, so
    the two tools cannot disagree. Raises ``ValueError``.
    """
    try:
        from robot_md.approval import entry_from_enrollment as _rm_entry  # type: ignore[import-not-found]
    except Exception:
        _rm_entry = None
    if _rm_entry is not None:
        return _rm_entry(payload)

    if payload.get("schema") != ENROLLMENT_SCHEMA:
        raise ValueError(f"enrollment payload: schema must be {ENROLLMENT_SCHEMA!r}")
    for key in ("ed25519_pub", "fingerprint", "purpose", "key_storage", "device_label"):
        if not isinstance(payload.get(key), str) or not payload[key]:
            raise ValueError(f"enrollment payload: {key} is required")
    if payload["purpose"] != APPROVER_PURPOSE:
        raise ValueError("enrollment payload: purpose must be 'hitl_approver'")
    ks = payload["key_storage"]
    if ks not in KEY_STORAGE_VALUES and not _KEY_STORAGE_X_RE.match(ks):
        raise ValueError(
            "enrollment payload: key_storage must be one of "
            + ", ".join(sorted(KEY_STORAGE_VALUES))
            + " or an x- value"
        )
    if len(payload["device_label"]) > 64:
        raise ValueError("enrollment payload: device_label is longer than 64 characters")
    if not _HEX64_RE.match(payload["fingerprint"]):
        raise ValueError("enrollment payload: fingerprint must be 64 hex characters")
    ed = base64.b64decode(payload["ed25519_pub"], validate=True)
    if len(ed) != 32:
        raise ValueError("enrollment payload: ed25519_pub is not a 32-byte key")
    pq_hash = payload.get("pq_pub_sha256")
    if "pq_pub" in payload:
        pq_pub = base64.b64decode(payload["pq_pub"], validate=True)
        if len(pq_pub) != ML_DSA_65_PUBLIC_KEY_BYTES:
            raise ValueError("enrollment payload: pq_pub is not an ML-DSA-65 public key")
        computed = hashlib.sha256(pq_pub).hexdigest()
        if pq_hash is not None and str(pq_hash).lower() != computed:
            raise ValueError("enrollment payload: pq_pub_sha256 does not match pq_pub")
        pq_hash = computed
    if not isinstance(pq_hash, str) or not _HEX64_RE.match(pq_hash):
        raise ValueError("enrollment payload: pq_pub_sha256 or pq_pub is required")
    pq_hash = pq_hash.lower()
    if payload.get("pq_kid") is not None and payload["pq_kid"] != pq_hash[:8]:
        raise ValueError("enrollment payload: pq_kid does not match the ML-DSA-65 key")
    fingerprint = approver_fingerprint(ed, pq_hash)
    if payload["fingerprint"].lower() != fingerprint:
        raise ValueError("enrollment payload: fingerprint does not match its keys; nothing written")
    principal = payload.get("principal_id") or ed25519_jwk_thumbprint(ed)
    entry = {
        "principal_id": str(principal),
        "ed25519_pub": base64.b64encode(ed).decode(),
        "pq_pub_sha256": pq_hash,
        "purpose": APPROVER_PURPOSE,
        "key_storage": payload["key_storage"],
        "device_label": payload["device_label"],
    }
    return entry, fingerprint


def add_approver_to_manifest_text(text: str, entry: dict[str, str]) -> str:
    """``text`` with ``entry`` appended to ``safety.hitl_approvers`` and the signature footer
    dropped (the caller re-signs). Refuses a key or principal that is already listed."""
    try:
        from robot_md.approval import add_approver_to_manifest_text as _rm_add  # type: ignore[import-not-found]
    except Exception:
        _rm_add = None
    # robot-md's helper edits only frontmatter manifests ("---" first). robot-gate's own `init`
    # writes a plain YAML manifest, which the local path below handles, so use robot-md's helper
    # only for the form it accepts.
    if _rm_add is not None and text.startswith("---"):
        return _rm_add(text, entry)

    import yaml

    from .manifest import _strip_sig_footer

    body, _, _ = _strip_sig_footer(text)
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", body, re.DOTALL)
    data = yaml.safe_load(m.group(1) if m else body) or {}
    if not isinstance(data, dict):
        raise ValueError("ROBOT.md is not a YAML mapping")
    safety = data.get("safety") if isinstance(data.get("safety"), dict) else {}
    existing = list(safety.get("hitl_approvers") or [])
    for e in existing:
        if not isinstance(e, dict):
            continue
        if e.get("ed25519_pub") == entry["ed25519_pub"]:
            raise ValueError("this approver key is already listed")
        if e.get("principal_id") == entry["principal_id"]:
            raise ValueError(f"principal {entry['principal_id']!r} is already listed with another key")
    existing.append(dict(entry))
    safety["hitl_approvers"] = existing
    data["safety"] = safety
    dumped = yaml.safe_dump(data, sort_keys=False)
    return f"---\n{dumped}---\n{m.group(2)}" if m else dumped


# --- Sessions -------------------------------------------------------------------


@dataclass
class PairingSession:
    pairing_id: str
    code_sha256: str
    auth_qr_session_id: str
    created_s: float
    expires_s: float
    qr: dict[str, Any]
    used: bool = False


@dataclass
class PendingEnrollment:
    pairing_id: str
    device_id: str
    entry: dict[str, str]
    fingerprint: str
    created_s: float
    expires_s: float
    done: bool = False

    def public_view(self) -> dict[str, Any]:
        return {
            "pairing_id": self.pairing_id,
            "device_id": self.device_id,
            "principal_id": self.entry["principal_id"],
            "device_label": self.entry.get("device_label"),
            "key_storage": self.entry.get("key_storage"),
            "fingerprint": self.fingerprint,
            "fingerprint_display": format_fingerprint(self.fingerprint),
            "expires_in_s": max(0, round(self.expires_s - time.time())),
        }


@dataclass
class PairingManager:
    """One-time pairing sessions and enrollments waiting for the console's confirmation."""

    clock: Callable[[], float] = time.time
    _sessions: dict[str, PairingSession] = field(default_factory=dict)
    _enrollments: dict[str, PendingEnrollment] = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def begin(self, *, gate_url: str, tls_sha256: str | None, ruri: str, cell_key: dict[str, Any] | None) -> tuple[PairingSession, str]:
        now = self.clock()
        code = secrets.token_urlsafe(12)
        sess = PairingSession(
            pairing_id="pair-" + secrets.token_hex(6),
            code_sha256=hashlib.sha256(code.encode()).hexdigest(),
            auth_qr_session_id="authqr-" + secrets.token_hex(8),
            created_s=now,
            expires_s=now + PAIRING_TTL_S,
            qr={},
        )
        sess.qr = {
            "schema": PAIRING_QR_SCHEMA,
            "gate_url": gate_url,
            "tls_sha256": tls_sha256,
            "ruri": ruri,
            "cell_pq_kid": (cell_key or {}).get("pq_kid"),
            "cell_ed25519_pub": (cell_key or {}).get("ed25519_pub"),
            "cell_ml_dsa_pub_sha256": (cell_key or {}).get("ml_dsa_pub_sha256"),
            "pairing_id": sess.pairing_id,
            "one_time_code": code,
            "auth_qr_session_id": sess.auth_qr_session_id,
            "expires_at_ms": int(sess.expires_s * 1000),
        }
        with self._lock:
            # One live session at a time: a new QR voids the old one.
            self._sessions = {sess.pairing_id: sess}
        return sess, code

    def take(self, one_time_code: str) -> PairingSession:
        """Consume the session for ``one_time_code`` (single use, 120 s)."""
        if not isinstance(one_time_code, str) or not one_time_code:
            raise PairingError("PAIRING_CODE_REQUIRED", "a one-time code from the console QR is required", 401)
        want = hashlib.sha256(one_time_code.encode()).hexdigest()
        now = self.clock()
        with self._lock:
            for sess in self._sessions.values():
                if hmac.compare_digest(sess.code_sha256, want):
                    if sess.used:
                        raise PairingError("PAIRING_CODE_USED", "this pairing code was already used", 401)
                    if now > sess.expires_s:
                        raise PairingError("PAIRING_CODE_EXPIRED", "this pairing code expired; show a new QR", 401)
                    sess.used = True
                    return sess
        raise PairingError("PAIRING_CODE_INVALID", "unknown pairing code", 401)

    def hold_enrollment(self, sess: PairingSession, device_id: str, entry: dict[str, str], fingerprint: str) -> PendingEnrollment:
        now = self.clock()
        pe = PendingEnrollment(
            pairing_id=sess.pairing_id,
            device_id=device_id,
            entry=entry,
            fingerprint=fingerprint,
            created_s=now,
            expires_s=now + ENROLLMENT_TTL_S,
        )
        with self._lock:
            self._enrollments[sess.pairing_id] = pe
        return pe

    def pending_enrollments(self) -> list[PendingEnrollment]:
        now = self.clock()
        with self._lock:
            return [e for e in self._enrollments.values() if not e.done and now <= e.expires_s]

    def confirm(self, pairing_id: str, fingerprint: str) -> PendingEnrollment:
        now = self.clock()
        with self._lock:
            pe = self._enrollments.get(pairing_id)
            if pe is None or pe.done or now > pe.expires_s:
                raise PairingError("ENROLLMENT_NOT_FOUND", "no enrollment is waiting for this pairing id", 404)
            given = re.sub(r"[^0-9a-f]", "", str(fingerprint or "").lower())
            if not hmac.compare_digest(given, pe.fingerprint):
                raise PairingError(
                    "FINGERPRINT_MISMATCH",
                    "the fingerprint typed at the console does not match the phone's; nothing written",
                    409,
                )
            pe.done = True
            return pe

    def auth_qr_session_ids(self) -> set[str]:
        with self._lock:
            return {s.auth_qr_session_id for s in self._sessions.values()}


__all__ = [
    "APPROVER_PURPOSE",
    "ENROLLMENT_SCHEMA",
    "PAIRING_QR_SCHEMA",
    "PAIRING_TTL_S",
    "PairingError",
    "PairingManager",
    "PendingEnrollment",
    "add_approver_to_manifest_text",
    "approver_fingerprint",
    "decode_enrollment",
    "ed25519_jwk_thumbprint",
    "entry_from_enrollment",
    "format_fingerprint",
]
