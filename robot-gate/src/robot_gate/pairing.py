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

Pairing 0.2 (robot-gate 0.9.0, SPEC-PAIRING sections 3.1 to 3.3): every session
makes a 16-byte secret. The QR carries it (``hearaura://robot/pair/2/...``) and
it never crosses the network. From it both sides derive the one-time code the
phone sends and a match key that neither side sends. A phone that says it can
(``client.match_code: 1``) gets a provisional bearer and a random nonce; it
shows a 6-digit match code computed from the match key, the nonce and its own
key's fingerprint, and a person types that code at the robot. Only then is the
key pinned and the bearer made full. Three wrong codes lock the enrollment and
the gate revokes the device.

Software with no safety rating (0 PL/SIL); never a replacement for the hardwired
ISO 13850 emergency stop.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

ENROLLMENT_SCHEMA = "rcan-hitl-approver-enrollment/0.1"
PAIRING_QR_SCHEMA = "robot-gate.pairing/0.1"
APPROVER_PURPOSE = "hitl_approver"
ML_DSA_65_PUBLIC_KEY_BYTES = 1952
PAIRING_TTL_S = 120.0
ENROLLMENT_TTL_S = 600.0

# --- Pairing 0.2 (SPEC-PAIRING 3.1 to 3.3) ---------------------------------------
PAIRING_LINK_PREFIX = "hearaura://robot/pair/"
PAIRING_LINK_VERSION = "2"
PAIRING_LINK_MAX_LEN = 160
PAIRING_SECRET_BYTES = 16
PAIR_CODE_LABEL = b"robot-gate.pair-code/1"
MATCH_KEY_LABEL = b"robot-gate.match-key/1"
MATCH_CODE_LABEL = "robot-gate.match/1"
CELL_PIN_LABEL = b"robot-gate.cell-pin/1\n"
ONE_TIME_CODE_LEN = 16
MATCH_DIGITS = 6
#: Wrong codes (match code or fingerprint form, shared) before an enrollment locks.
MATCH_ATTEMPTS = 3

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


#: A principal id the gate writes into ROBOT.md: 1 to 128 letters, digits and ``. _ : @ + -``
#: (a JWK thumbprint, the default, fits). Checked at the door, with or without robot-md.
PRINCIPAL_ID_RE = re.compile(r"^[A-Za-z0-9._:@+-]{1,128}$")
#: The longest device label the gate keeps (enrollment and device record).
LABEL_MAX_CHARS = 64


def check_principal_id(value: Any) -> str:
    """``value`` when it is an acceptable principal id, else ``ValueError`` (fixed words)."""
    if not isinstance(value, str) or PRINCIPAL_ID_RE.fullmatch(value) is None:
        raise ValueError(
            "enrollment payload: principal_id must be 1 to 128 of the characters A-Z a-z 0-9 . _ : @ + -"
        )
    return value


def check_label_text(value: Any, what: str, *, max_chars: int = LABEL_MAX_CHARS) -> str:
    """A label or location: a non-empty string of printable characters, at most ``max_chars``
    (no control, format or line-break characters). Raises ``ValueError`` (fixed words)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} is required")
    if len(value) > max_chars:
        raise ValueError(f"{what} is longer than {max_chars} characters")
    if not value.isprintable():
        raise ValueError(f"{what} has a character that is not printable")
    return value


def entry_from_enrollment(payload: dict[str, Any]) -> tuple[dict[str, str], str]:
    """Check a payload; return (the ``safety.hitl_approvers`` entry, the fingerprint).

    Uses ``robot_md.approval.entry_from_enrollment`` when robot-md is installed, so
    the two tools cannot disagree; either way the gate's own checks follow: the principal id
    (:data:`PRINCIPAL_ID_RE`) and a printable device label of at most 64 characters. Every value
    of the entry is a plain string. Raises ``ValueError``.
    """
    entry, fingerprint = _entry_from_enrollment_payload(payload)
    out = {k: v for k, v in entry.items()}
    out["principal_id"] = check_principal_id(out.get("principal_id"))
    out["device_label"] = check_label_text(out.get("device_label"), "enrollment payload: device_label")
    for key in ("ed25519_pub", "pq_pub_sha256", "purpose", "key_storage"):
        if not isinstance(out.get(key), str) or not out[key].isprintable():
            raise ValueError(f"enrollment payload: {key} is not a plain string")
    return {k: str(v) for k, v in out.items()}, fingerprint


def _entry_from_enrollment_payload(payload: dict[str, Any]) -> tuple[dict[str, str], str]:
    """The payload checks themselves (robot-md's when installed, else the same rules here)."""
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
    raw_principal = payload.get("principal_id")
    principal = ed25519_jwk_thumbprint(ed) if raw_principal is None else raw_principal
    entry = {
        "principal_id": principal,
        "ed25519_pub": base64.b64encode(ed).decode(),
        "pq_pub_sha256": pq_hash,
        "purpose": APPROVER_PURPOSE,
        "key_storage": payload["key_storage"],
        "device_label": payload["device_label"],
    }
    return entry, fingerprint


def _quoted(value: str) -> Any:
    """``value`` as a double-quoted YAML string when ruamel.yaml writes the file, so YAML 1.1 (the
    gate's reader) and YAML 1.2 read the same string (``no``, ``on``, ``12:30`` stay text).
    PyYAML alone quotes such strings itself."""
    try:
        # Only when ruamel.yaml itself loads: then it, not PyYAML, writes the file.
        from ruamel.yaml import YAML  # type: ignore[import-not-found]  # noqa: F401
        from ruamel.yaml.scalarstring import DoubleQuotedScalarString  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - optional: PyYAML is the fallback writer
        return value
    return DoubleQuotedScalarString(value)


def _readback_check(old_text: str, new_text: str, expect: Callable[[dict[str, Any]], None]) -> None:
    """Refuse (``ValueError``) unless ``new_text``, read with the gate's own reader, equals
    ``old_text`` read the same way with exactly ``expect`` applied. What the writer wrote is
    what the gate will read."""
    from .manifest import _parse_yaml_body, _strip_sig_footer

    try:
        old = _parse_yaml_body(_strip_sig_footer(old_text)[0])
        new = _parse_yaml_body(_strip_sig_footer(new_text)[0])
    except Exception as exc:  # noqa: BLE001 - a text the gate cannot read is refused
        raise ValueError(f"the new ROBOT.md would not read back ({type(exc).__name__}); nothing written") from None
    expected = copy.deepcopy(old)
    expect(expected)
    if new != expected:
        raise ValueError("the new ROBOT.md would read back differently from what was written; nothing written")


def _expect_appended(data: dict[str, Any], path: tuple[str, ...], item: dict[str, str]) -> None:
    node: Any = data
    for i, key in enumerate(path):
        last = i == len(path) - 1
        if node.get(key) is None:
            node[key] = [] if last else {}
        node = node[key]
    node.append(dict(item))


def add_approver_to_manifest_text(text: str, entry: dict[str, str]) -> str:
    """``text`` with ``entry`` appended to ``safety.hitl_approvers`` and the signature footer
    dropped (the caller re-signs). Refuses a key or principal that is already listed.

    A ``---`` manifest goes through robot-md's own writer when robot-md is installed, so the two
    tools cannot disagree; everything else (a plain YAML manifest from ``robot-gate init``, or
    no robot-md) goes through :func:`edit_manifest_safety_text`. Every value is written as a
    quoted string, and the result is refused unless it reads back, with the gate's reader, as
    the old file plus exactly this entry."""
    plain = {k: str(v) for k, v in entry.items()}
    quoted = {k: _quoted(v) for k, v in plain.items()}
    try:
        from robot_md.approval import add_approver_to_manifest_text as _rm_add  # type: ignore[import-not-found]
    except Exception:
        _rm_add = None
    # robot-md's helper edits only frontmatter manifests ("---" first).
    if _rm_add is not None and text.startswith("---"):
        try:
            new_text = _rm_add(text, quoted)
        except _yaml_errors():
            raise ValueError(MANIFEST_NOT_YAML) from None
    else:
        new_text = edit_manifest_safety_text(text, _approver_edit(quoted))
    _readback_check(text, new_text, lambda d: _expect_appended(d, ("safety", "hitl_approvers"), plain))
    return new_text


# --- Pairing 0.2: secret, one-time code, match key, match code, link -------------


def b32_nopad(raw: bytes) -> str:
    """RFC 4648 base32 without padding (``A-Z2-7``)."""
    return base64.b32encode(bytes(raw)).decode("ascii").rstrip("=")


def _hmac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(bytes(key), msg, hashlib.sha256).digest()


def secret_text(secret: bytes) -> str:
    """The 26-character QR form of a 16-byte pairing secret."""
    if len(secret) != PAIRING_SECRET_BYTES:
        raise ValueError("a pairing secret is 16 bytes")
    return b32_nopad(secret)


def derive_one_time_code(secret: bytes) -> str:
    """The first 16 characters of base32(HMAC-SHA256(secret, "robot-gate.pair-code/1"))."""
    return b32_nopad(_hmac(secret, PAIR_CODE_LABEL))[:ONE_TIME_CODE_LEN]


def derive_match_key(secret: bytes) -> bytes:
    """HMAC-SHA256(secret, "robot-gate.match-key/1"), 32 bytes. Never sent by either side."""
    return _hmac(secret, MATCH_KEY_LABEL)


_ASCII_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def normalize_one_time_code(code: str) -> str:
    """The gate uppercases a one-time code before hashing it (3.1). ASCII letters only: no
    other character is folded onto a code letter."""
    return code.translate(_ASCII_UPPER)


def one_time_code_sha256(code: str) -> str:
    return hashlib.sha256(normalize_one_time_code(code).encode("utf-8")).hexdigest()


def match_code(match_key: bytes, pairing_id: str, match_nonce: str, fingerprint: str) -> str:
    """The 6-digit match code (3.3): the first 8 bytes, big endian, of
    HMAC-SHA256(match_key, "robot-gate.match/1\n" + pairing_id + "\n" + match_nonce + "\n" +
    fingerprint), mod 10^6, zero padded."""
    msg = "\n".join((MATCH_CODE_LABEL, pairing_id, match_nonce, fingerprint)).encode("utf-8")
    value = int.from_bytes(_hmac(match_key, msg)[:8], "big") % (10**MATCH_DIGITS)
    return f"{value:0{MATCH_DIGITS}d}"


def normalize_match_code(text: Any) -> str | None:
    """Six digits with any spaces removed, or None when it is not that."""
    if not isinstance(text, str):
        return None
    digits = text.replace(" ", "")
    return digits if re.fullmatch(r"[0-9]{%d}" % MATCH_DIGITS, digits) else None


def cell_pin(ruri: str, ed25519_pub: bytes, ml_dsa_pub_sha256: bytes) -> bytes:
    """SHA-256 of the cell pin preimage (3.1); the link carries its first 16 bytes."""
    if len(ed25519_pub) != 32 or len(ml_dsa_pub_sha256) != 32:
        raise ValueError("cell pin needs a 32-byte Ed25519 key and a 32-byte ML-DSA key hash")
    return hashlib.sha256(
        CELL_PIN_LABEL + ruri.encode("utf-8") + b"\n" + bytes(ed25519_pub) + bytes(ml_dsa_pub_sha256)
    ).digest()


def cell_pin_text(cell_key: dict[str, Any] | None, ruri: str) -> str | None:
    """The link's CELL part for the cell's public key, or None when the key is not known."""
    if not cell_key:
        return None
    try:
        ed = base64.b64decode(str(cell_key.get("ed25519_pub") or ""), validate=True)
        ml = bytes.fromhex(str(cell_key.get("ml_dsa_pub_sha256") or ""))
        return b32_nopad(cell_pin(ruri, ed, ml)[:16])
    except (ValueError, TypeError):
        return None


def tls_pin_text(tls_sha256_hex: str) -> str:
    """The link's TLS part: base32 of the first 16 bytes of the leaf certificate's SHA-256."""
    raw = bytes.fromhex(tls_sha256_hex)
    if len(raw) != 32:
        raise ValueError("tls_sha256 must be 64 hex characters")
    return b32_nopad(raw[:16])


_LINK_LABEL_RE = re.compile(r"^[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?$")
_IPV4_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")


def link_host_ok(host: str) -> bool:
    """HOST rules of 3.1, on the uppercased host: four decimal octets 0-255 without leading
    zeros, or DNS labels ``[A-Z0-9-]`` of 1 to 63 characters (no leading or trailing dash) with
    a letter in the last label; at most 63 characters; no IPv6."""
    if not host or len(host) > 63 or host.startswith(".") or host.endswith("."):
        return False
    parts = host.split(".")
    if len(parts) == 4 and all(_IPV4_OCTET_RE.match(p) for p in parts):
        return all(int(p) <= 255 for p in parts)
    if not all(_LINK_LABEL_RE.match(p) for p in parts):
        return False
    return any(c.isalpha() for c in parts[-1])


def link_host_port(gate_url: str) -> str | None:
    """``HOST:PORT`` for the link from an ``https`` gate URL, uppercased, or None when the URL
    is not https or its host does not fit the link's rules (3.1)."""
    try:
        parts = urlsplit(str(gate_url or "").strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() != "https" or not parts.hostname:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        return None
    host = parts.hostname.upper()
    port = 443 if port is None else port
    if not link_host_ok(host) or not 1 <= port <= 65535:
        return None
    return f"{host}:{port}"


def pairing_link(*, host_port: str, secret: bytes, tls_sha256_hex: str, cell: str) -> str:
    """``hearaura://robot/pair/2/<HOST>:<PORT>/<SECRET>/<TLS>/<CELL>`` (3.1)."""
    link = PAIRING_LINK_PREFIX + "/".join(
        (PAIRING_LINK_VERSION, host_port, secret_text(secret), tls_pin_text(tls_sha256_hex), cell)
    )
    if len(link) > PAIRING_LINK_MAX_LEN:
        raise ValueError("pairing link is longer than 160 characters")
    return link


# --- Manifest edits (enrollment and the E-stop declaration) -----------------------


def _split_frontmatter(text: str) -> tuple[str, str] | None:
    """(YAML, the rest from the closing marker on) for a ``---`` manifest, else None."""
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end < 0:
        raise ValueError("manifest has no closing '---' frontmatter marker")
    return text[3:end].lstrip("\n"), text[end + 4 :]


def _round_trip_yaml() -> Any:
    """ruamel.yaml in round-trip mode when installed (keeps comments and layout), else None."""
    try:
        from ruamel.yaml import YAML  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - optional: PyYAML is the fallback
        return None
    y = YAML()
    y.preserve_quotes = True
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096
    return y


#: The refusal when ROBOT.md cannot be parsed for an edit.
MANIFEST_NOT_YAML = "ROBOT.md could not be read as YAML. ROBOT.md was not changed."


def _yaml_errors() -> tuple[type[BaseException], ...]:
    """The YAML parse errors of PyYAML and, when installed, ruamel.yaml."""
    import yaml

    errors: list[type[BaseException]] = [yaml.YAMLError]
    try:
        from ruamel.yaml.error import YAMLError as RuamelYAMLError  # type: ignore[import-not-found]

        errors.append(RuamelYAMLError)
    except Exception:  # noqa: BLE001 - ruamel is optional
        pass
    return tuple(errors)


def edit_manifest_safety_text(text: str, edit: Callable[[Any], None]) -> str:
    """``text`` with ``edit(safety)`` applied to its ``safety`` mapping and the signature footer
    dropped (the caller re-signs). The one manifest writer for enrollment and ``estop add``.

    Works on both manifest shapes: YAML between ``---`` markers followed by Markdown (the
    shape robot-md writes) and a plain YAML file (the shape ``robot-gate init`` writes); the
    output keeps the shape it was given. With ruamel.yaml installed (robot-md brings it)
    comments, key order and quoting are kept; without it the file is rewritten with PyYAML
    (keys and their order kept, comments lost). ``edit`` raises ``ValueError`` to refuse; a
    missing ``safety`` mapping is created. Raises ``ValueError``.
    """
    import io

    import yaml

    from .manifest import _strip_sig_footer

    body, _, _ = _strip_sig_footer(text)
    split = _split_frontmatter(body)
    yaml_src, rest = split if split is not None else (body, None)
    rt = _round_trip_yaml()
    try:
        if rt is not None:
            data = rt.load(yaml_src)
        else:
            data = yaml.safe_load(yaml_src)
    except _yaml_errors():
        # For example a duplicate key, which ruamel refuses: a plain refusal, nothing written.
        raise ValueError(MANIFEST_NOT_YAML) from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("ROBOT.md is not a YAML mapping")
    safety = data.get("safety")
    if safety is None:
        safety = {}
        data["safety"] = safety
    if not isinstance(safety, dict):
        raise ValueError("safety must be a mapping")
    edit(safety)
    if rt is not None:
        buf = io.StringIO()
        rt.dump(data, buf)
        dumped = buf.getvalue()
    else:
        dumped = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=4096)
    if rest is None:
        return dumped
    return "---\n" + dumped.rstrip("\n") + "\n---" + rest


def _approver_edit(entry: dict[str, str]) -> Callable[[Any], None]:
    def edit(safety: Any) -> None:
        approvers = safety.get("hitl_approvers")
        if approvers is None:
            approvers = []
            safety["hitl_approvers"] = approvers
        if not isinstance(approvers, list):
            raise ValueError("safety.hitl_approvers must be a list")
        try:
            approvers.fa.set_block_style()  # ruamel: `hitl_approvers: []` would stay flow style
        except AttributeError:
            pass
        for e in approvers:
            if not isinstance(e, dict):
                continue
            if e.get("ed25519_pub") == entry["ed25519_pub"]:
                raise ValueError("this approver key is already listed")
            if e.get("principal_id") == entry["principal_id"]:
                raise ValueError(f"principal {entry['principal_id']!r} is already listed with another key")
        approvers.append(dict(entry))

    return edit


ESTOP_ID_RE = re.compile(r"^estop-([1-9][0-9]{0,5})$")
_ESTOP_TEXT_MAX = 120


def _clean_estop_text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"the E-stop {what} is required")
    text = value.strip()
    if len(text) > _ESTOP_TEXT_MAX:
        raise ValueError(f"the E-stop {what} is longer than {_ESTOP_TEXT_MAX} characters")
    if any(not ch.isprintable() for ch in text):
        raise ValueError(f"the E-stop {what} has a control character")
    return text


def next_estop_id(existing_ids: list[str]) -> str:
    """The lowest ``estop-N`` (N from 1) that is not taken."""
    taken = set(existing_ids)
    n = 1
    while f"estop-{n}" in taken:
        n += 1
    return f"estop-{n}"


def add_estop_device_to_manifest_text(
    text: str, *, label: str, location: str, device_id: str | None = None
) -> tuple[str, str]:
    """``text`` with ``{id, label, location}`` appended to ``safety.estop.devices`` and the
    signature footer dropped (the caller re-signs, as ``robot-gate sign`` does). Returns
    (new text, the device id).

    Keeps every other key of ``safety.estop`` (and comments where ruamel.yaml is installed).
    ``device_id`` defaults to the next free ``estop-N``; an id that is already declared is
    refused. Same writer as enrollment, so both manifest shapes work with and without
    robot-md installed. Raises ``ValueError``.
    """
    label = _clean_estop_text(label, "label")
    location = _clean_estop_text(location, "location")
    check_label_text(label, "the E-stop label", max_chars=_ESTOP_TEXT_MAX)
    check_label_text(location, "the E-stop location", max_chars=_ESTOP_TEXT_MAX)
    if device_id is not None and (not isinstance(device_id, str) or not ESTOP_ID_RE.match(device_id)):
        raise ValueError("an E-stop id looks like estop-1")
    chosen: dict[str, str] = {}

    def edit(safety: Any) -> None:
        estop = safety.get("estop")
        if estop is None:
            estop = {}
            safety["estop"] = estop
        if not isinstance(estop, dict):
            raise ValueError("safety.estop must be a mapping")
        devices = estop.get("devices")
        if devices is None:
            devices = []
            estop["devices"] = devices
        if not isinstance(devices, list):
            raise ValueError("safety.estop.devices must be a list")
        try:
            devices.fa.set_block_style()
        except AttributeError:
            pass
        ids = [str(d.get("id")) for d in devices if isinstance(d, dict) and d.get("id") is not None]
        new_id = device_id or next_estop_id(ids)
        if new_id in ids:
            raise ValueError(f"an E-stop with id {new_id!r} is already declared")
        devices.append({"id": _quoted(new_id), "label": _quoted(label), "location": _quoted(location)})
        chosen["id"] = new_id

    new_text = edit_manifest_safety_text(text, edit)
    item = {"id": chosen["id"], "label": label, "location": location}
    _readback_check(text, new_text, lambda d: _expect_appended(d, ("safety", "estop", "devices"), item))
    return new_text, chosen["id"]


# --- Sessions -------------------------------------------------------------------


@dataclass
class PairingSession:
    pairing_id: str
    code_sha256: str
    auth_qr_session_id: str
    created_s: float
    expires_s: float
    #: The QR's members without the one-time code (the session keeps only its SHA-256).
    qr: dict[str, Any] = field(repr=False)
    used: bool = False
    #: Derived from the session's secret; in memory only, never sent, logged or audited.
    match_key: bytes = field(default=b"", repr=False)
    #: Begun by ``robot-gate phone pair``: only a match-code client may complete it.
    require_match_code: bool = False
    #: The pin the session was begun with (the phone link's certificate), or None.
    tls_sha256: str | None = None

    def qr_with_code(self, one_time_code: str) -> dict[str, Any]:
        """The QR for the begin reply: the stored members with the one-time code in its place."""
        out: dict[str, Any] = {}
        for k, v in self.qr.items():
            out[k] = v
            if k == "pairing_id":
                out["one_time_code"] = one_time_code
        out.setdefault("one_time_code", one_time_code)
        return out


@dataclass
class PendingEnrollment:
    pairing_id: str
    device_id: str
    entry: dict[str, str]
    fingerprint: str
    created_s: float
    expires_s: float
    done: bool = False
    #: True when the phone sent ``client.match_code: 1``: only the match code confirms it.
    match_code_supported: bool = False
    #: Random per enrollment (32 hex); sent to the phone in its pair-complete reply only.
    match_nonce: str | None = field(default=None, repr=False)
    match_key: bytes = field(default=b"", repr=False)
    #: The enrollment's keys equal a pinned approver's (decided at pair/complete).
    already_pinned: bool = False
    attempts_left: int = MATCH_ATTEMPTS

    def public_view(self) -> dict[str, Any]:
        """What ``GET /v1/pair/enrollments`` shows: public keys and counters only, never the
        nonce, the match key or the match code."""
        return {
            "pairing_id": self.pairing_id,
            "device_id": self.device_id,
            "principal_id": self.entry["principal_id"],
            "device_label": self.entry.get("device_label"),
            "key_storage": self.entry.get("key_storage"),
            "fingerprint": self.fingerprint,
            "fingerprint_display": format_fingerprint(self.fingerprint),
            "expires_in_s": max(0, round(self.expires_s - time.time())),
            "match_code_supported": self.match_code_supported,
            "attempts_left": self.attempts_left,
            # The enrollment's keys equal a pinned approver's (the match code is still required).
            "already_pinned": self.already_pinned,
        }

    def expected_match_code(self) -> str:
        if not self.match_code_supported or not self.match_nonce or not self.match_key:
            raise ValueError("this enrollment has no match code")
        return match_code(self.match_key, self.pairing_id, self.match_nonce, self.fingerprint)


class EnrollmentLocked(PairingError):
    """The third wrong code: the enrollment is gone and its device must be revoked."""

    def __init__(self, pe: PendingEnrollment) -> None:
        super().__init__(
            "ENROLLMENT_LOCKED",
            "three wrong codes: nothing was enrolled and this pairing is closed; pair the phone again",
            409,
        )
        self.enrollment = pe


def _random_secret() -> bytes:
    return secrets.token_bytes(PAIRING_SECRET_BYTES)


def _random_pairing_id() -> str:
    return "pair-" + secrets.token_hex(6)


def _random_nonce() -> str:
    return secrets.token_hex(16)


@dataclass
class PairingManager:
    """One-time pairing sessions and enrollments waiting for the console's confirmation.

    ``secret_source``, ``pairing_id_source`` and ``nonce_source`` exist so tests can use the
    contract's fixed vectors; the gate uses the random defaults."""

    clock: Callable[[], float] = time.time
    secret_source: Callable[[], bytes] = _random_secret
    pairing_id_source: Callable[[], str] = _random_pairing_id
    nonce_source: Callable[[], str] = _random_nonce
    _sessions: dict[str, PairingSession] = field(default_factory=dict)
    _enrollments: dict[str, PendingEnrollment] = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def begin(
        self,
        *,
        gate_url: str,
        tls_sha256: str | None,
        ruri: str,
        cell_key: dict[str, Any] | None,
        require_match_code: bool = False,
    ) -> tuple[PairingSession, str, bytes]:
        """Start a session. Returns (session, one-time code, the 16-byte secret).

        The secret is returned for the QR only: the session keeps the code's SHA-256 and the
        match key, never the secret. A new session voids every older one."""
        now = self.clock()
        secret = bytes(self.secret_source())
        if len(secret) != PAIRING_SECRET_BYTES:
            raise ValueError("a pairing secret is 16 bytes")
        code = derive_one_time_code(secret)
        sess = PairingSession(
            pairing_id=str(self.pairing_id_source()),
            code_sha256=one_time_code_sha256(code),
            auth_qr_session_id="authqr-" + secrets.token_hex(8),
            created_s=now,
            expires_s=now + PAIRING_TTL_S,
            qr={},
            match_key=derive_match_key(secret),
            require_match_code=bool(require_match_code),
            tls_sha256=tls_sha256,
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
            "auth_qr_session_id": sess.auth_qr_session_id,
            "expires_at_ms": int(sess.expires_s * 1000),
        }
        with self._lock:
            # One live session at a time: a new QR voids the old one.
            self._sessions = {sess.pairing_id: sess}
        return sess, code, secret

    def take(self, one_time_code: str) -> PairingSession:
        """Consume the session for ``one_time_code`` (single use, 120 s). The code is
        uppercased before it is hashed."""
        if not isinstance(one_time_code, str) or not one_time_code:
            raise PairingError("PAIRING_CODE_REQUIRED", "a one-time code from the console QR is required", 401)
        want = one_time_code_sha256(one_time_code)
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

    def cancel(self, pairing_id: str | None = None) -> PairingSession | None:
        """End the open session (``pairing_id`` None) or the open session with that id: its
        one-time code no longer completes. Returns the session ended, or None."""
        with self._lock:
            for sid, sess in list(self._sessions.items()):
                if pairing_id is None or sid == pairing_id:
                    self._sessions.pop(sid, None)
                    return sess
        return None

    def hold_enrollment(
        self,
        sess: PairingSession,
        device_id: str,
        entry: dict[str, str],
        fingerprint: str,
        *,
        match_code_supported: bool = False,
        already_pinned: bool = False,
    ) -> PendingEnrollment:
        now = self.clock()
        pe = PendingEnrollment(
            pairing_id=sess.pairing_id,
            device_id=device_id,
            entry=entry,
            fingerprint=fingerprint,
            created_s=now,
            expires_s=now + ENROLLMENT_TTL_S,
            match_code_supported=bool(match_code_supported),
            match_nonce=str(self.nonce_source()) if match_code_supported else None,
            match_key=sess.match_key if match_code_supported else b"",
            already_pinned=bool(already_pinned),
        )
        with self._lock:
            self._enrollments[sess.pairing_id] = pe
        return pe

    def pending_enrollments(self) -> list[PendingEnrollment]:
        now = self.clock()
        with self._lock:
            return [e for e in self._enrollments.values() if not e.done and now <= e.expires_s]

    def take_expired(self) -> list[PendingEnrollment]:
        """Remove and return the enrollments whose 600 s ran out before they were confirmed."""
        now = self.clock()
        with self._lock:
            gone = [e for e in self._enrollments.values() if not e.done and now > e.expires_s]
            for e in gone:
                self._enrollments.pop(e.pairing_id, None)
        return gone

    def drop_for_devices(self, device_ids: set[str]) -> list[PendingEnrollment]:
        """Remove (and return) the waiting enrollments held for ``device_ids``."""
        with self._lock:
            gone = [e for e in self._enrollments.values() if not e.done and e.device_id in device_ids]
            for e in gone:
                self._enrollments.pop(e.pairing_id, None)
        return gone

    def confirm(self, pairing_id: str, fingerprint: str | None = None, *, match_code: Any = None) -> PendingEnrollment:
        """Check the code a person typed at the robot. Does not mark the enrollment done: the
        caller calls :meth:`finish` once the manifest write succeeded.

        * An enrollment from a match-code client takes only ``match_code`` (409
          ``MATCH_CODE_REQUIRED`` for the fingerprint form; no attempt used).
        * A wrong match code (409 ``MATCH_CODE_MISMATCH``) or fingerprint (409
          ``FINGERPRINT_MISMATCH``) uses one of the same 3 attempts. The third raises
          :class:`EnrollmentLocked` (409 ``ENROLLMENT_LOCKED``) and removes the enrollment;
          later calls are 404 ``ENROLLMENT_NOT_FOUND``.
        * Codes are compared in constant time.
        """
        now = self.clock()
        with self._lock:
            pe = self._enrollments.get(pairing_id)
            if pe is None or pe.done or now > pe.expires_s:
                raise PairingError("ENROLLMENT_NOT_FOUND", "no enrollment is waiting for this pairing id", 404)
            if match_code is not None:
                if not pe.match_code_supported:
                    raise PairingError(
                        "MATCH_CODE_NOT_SUPPORTED",
                        "this phone did not offer a match code; confirm its fingerprint instead",
                        409,
                    )
                typed = normalize_match_code(match_code) or ""
                expected = pe.expected_match_code()
                ok = hmac.compare_digest(typed.encode("ascii"), expected.encode("ascii"))
                wrong_code, wrong_reason = (
                    "MATCH_CODE_MISMATCH",
                    "the code typed at the robot does not match the phone's; nothing written",
                )
            else:
                if pe.match_code_supported:
                    raise PairingError(
                        "MATCH_CODE_REQUIRED",
                        "this phone shows a 6-digit match code; type that code (match_code), not the fingerprint",
                        409,
                    )
                given = re.sub(r"[^0-9a-f]", "", str(fingerprint or "").lower())
                ok = hmac.compare_digest(given.encode("ascii"), pe.fingerprint.encode("ascii"))
                wrong_code, wrong_reason = (
                    "FINGERPRINT_MISMATCH",
                    "the fingerprint typed at the console does not match the phone's; nothing written",
                )
            if ok:
                return pe
            pe.attempts_left -= 1
            if pe.attempts_left <= 0:
                self._enrollments.pop(pe.pairing_id, None)
                raise EnrollmentLocked(pe)
            err = PairingError(wrong_code, wrong_reason, 409)
            err.attempts_left = pe.attempts_left  # type: ignore[attr-defined]
            raise err

    def finish(self, pe: PendingEnrollment) -> None:
        """Mark an enrollment done (after its manifest write succeeded, or it was already pinned)."""
        with self._lock:
            pe.done = True
            self._enrollments.pop(pe.pairing_id, None)

    def auth_qr_session_ids(self) -> set[str]:
        with self._lock:
            return {s.auth_qr_session_id for s in self._sessions.values()}


__all__ = [
    "APPROVER_PURPOSE",
    "EnrollmentLocked",
    "MATCH_ATTEMPTS",
    "MATCH_DIGITS",
    "PAIRING_LINK_PREFIX",
    "add_estop_device_to_manifest_text",
    "b32_nopad",
    "cell_pin",
    "cell_pin_text",
    "derive_match_key",
    "derive_one_time_code",
    "edit_manifest_safety_text",
    "link_host_ok",
    "link_host_port",
    "match_code",
    "next_estop_id",
    "normalize_match_code",
    "pairing_link",
    "secret_text",
    "tls_pin_text",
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
