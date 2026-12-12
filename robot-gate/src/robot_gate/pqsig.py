"""Hybrid signing for robot-gate: profile ``pqc-hybrid-v1`` (Ed25519 + ML-DSA-65).

Every signature robot-gate creates is made with two keys over the SAME bytes:
Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204, pure mode, empty context). Both
halves must verify. The profile is RCAN's (rcan-spec docs/crypto/pqc-profile.md);
nothing here is new format.

Signature value (written into a record's existing signature slot)::

    pqc-hybrid-v1.<ed25519 base64url, no padding>.<ml-dsa-65 base64url, no padding>

Key file (JSON, same shape as robot-md's, ML-DSA stored as the 32-byte FIPS 204 seed)::

    {"kind": "robot-gate-signing-key", "profile": "pqc-hybrid-v1", "pq_kid": "<8 hex>",
     "ed25519": {"pub": b64, "sec": b64}, "ml_dsa": {"pub": b64, "seed": b64}}

The public file drops ``sec`` and ``seed``. Readers also accept a legacy Ed25519
PEM (classical only) and robot-md's ``ml_dsa.sec`` expanded key (signs through
dilithium-py when that package is installed).

Verification policy (no downgrade):

* hybrid signature: both halves must verify, else reject;
* Ed25519-only signature: verifies as profile ``"ed25519"`` ("classical signature only");
* ``require_pq=True`` rejects Ed25519-only signatures;
* if the signer's key on record has an ML-DSA half, an Ed25519-only signature
  from it is rejected, so stripping the ML-DSA half never yields a valid record.

A valid signature shows a record is intact and was signed by the key given. It is
a software check with 0 PL/SIL credit.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

PROFILE_HYBRID = "pqc-hybrid-v1"
PROFILE_ED25519 = "ed25519"
LEGACY_ALGS = frozenset({"ed25519", "Ed25519", "EdDSA"})
HYBRID_PREFIX = PROFILE_HYBRID + "."

KEY_KIND_PRIVATE = "robot-gate-signing-key"
KEY_KIND_PUBLIC = "robot-gate-public-key"

ED25519_SIG_BYTES = 64
MLDSA65_SIG_BYTES = 3309
MLDSA65_PUB_BYTES = 1952
MLDSA65_EXPANDED_SEC_BYTES = 4032

HYBRID_NOTE = "signed with ML-DSA-65 (FIPS 204) and Ed25519; both verified"
CLASSICAL_NOTE = "classical signature only (Ed25519); no ML-DSA-65 half"


class LegacySigningKeyError(ValueError):
    """Raised when asked to sign with a key that has no ML-DSA-65 half.

    New records are always hybrid. Upgrade the key with ``robot-gate keys upgrade``
    (keeps the Ed25519 half and its kid) or mint a new one with ``robot-gate keys new``.
    """


# --------------------------------------------------------------------------------------
# encoding helpers
# --------------------------------------------------------------------------------------


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def decode_b64_any(text: str) -> bytes:
    """Decode standard or url-safe base64, padded or not. Raises ValueError."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("empty base64")
    pad = "=" * (-len(raw) % 4)
    try:
        if "-" in raw or "_" in raw:
            return base64.urlsafe_b64decode(raw + pad)
        return base64.b64decode(raw + pad, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"malformed base64: {exc}") from exc


def pq_kid_from_pub(ml_dsa_pub: bytes) -> str:
    """RCAN pq_kid: first 8 lowercase hex characters of SHA-256 over the raw ML-DSA-65 public key."""
    return hashlib.sha256(ml_dsa_pub).hexdigest()[:8]


def is_hybrid_value(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(HYBRID_PREFIX)


def encode_hybrid(ed_sig: bytes, ml_sig: bytes) -> str:
    return f"{HYBRID_PREFIX}{b64url(ed_sig)}.{b64url(ml_sig)}"


def split_hybrid(value: str) -> tuple[bytes, bytes]:
    """Split a ``pqc-hybrid-v1.<ed>.<ml>`` string. Raises ValueError on any format problem,
    including a missing half."""
    parts = (value or "").strip().split(".")
    if len(parts) != 3 or parts[0] != PROFILE_HYBRID:
        raise ValueError("not a pqc-hybrid-v1 signature (expected pqc-hybrid-v1.<ed25519>.<ml_dsa>)")
    if not parts[1] or not parts[2]:
        raise ValueError("pqc-hybrid-v1 signature is missing a half; both halves are required")
    ed = decode_b64_any(parts[1])
    ml = decode_b64_any(parts[2])
    if len(ed) != ED25519_SIG_BYTES:
        raise ValueError(f"Ed25519 half is {len(ed)} bytes, expected {ED25519_SIG_BYTES}")
    if len(ml) != MLDSA65_SIG_BYTES:
        raise ValueError(f"ML-DSA-65 half is {len(ml)} bytes, expected {MLDSA65_SIG_BYTES}")
    return ed, ml


# --------------------------------------------------------------------------------------
# keys
# --------------------------------------------------------------------------------------


def _ed_raw_pub(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@dataclass(frozen=True)
class PublicKeys:
    """A signer's public half: Ed25519 always, ML-DSA-65 when the key is hybrid."""

    ed25519: Ed25519PublicKey
    ml_dsa_pub: bytes | None = None

    @property
    def is_hybrid(self) -> bool:
        return self.ml_dsa_pub is not None

    @property
    def ed25519_raw(self) -> bytes:
        return _ed_raw_pub(self.ed25519)

    @property
    def pq_kid(self) -> str | None:
        return pq_kid_from_pub(self.ml_dsa_pub) if self.ml_dsa_pub else None

    @property
    def profile(self) -> str:
        return PROFILE_HYBRID if self.is_hybrid else PROFILE_ED25519

    def ml_dsa(self) -> MLDSA65PublicKey | None:
        return MLDSA65PublicKey.from_public_bytes(self.ml_dsa_pub) if self.ml_dsa_pub else None

    def to_json(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "kind": KEY_KIND_PUBLIC,
            "profile": self.profile,
            "ed25519": {"pub": b64(self.ed25519_raw)},
        }
        if self.ml_dsa_pub is not None:
            doc["pq_kid"] = self.pq_kid
            doc["ml_dsa"] = {"pub": b64(self.ml_dsa_pub)}
        return doc

    def to_pem(self) -> bytes:
        """Ed25519 half as SubjectPublicKeyInfo PEM (for tools that only read Ed25519)."""
        return self.ed25519.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def okp_jwk(self) -> dict[str, str]:
        """Ed25519 public JWK; hybrid keys carry ``pq_kid`` and RCAN's ``pqc_public_key`` (base64url)."""
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(self.ed25519_raw)}
        if self.ml_dsa_pub is not None:
            jwk["pq_kid"] = self.pq_kid or ""
            jwk["pqc_public_key"] = b64url(self.ml_dsa_pub)
        return jwk


@dataclass(frozen=True)
class SigningKey:
    ed25519: Ed25519PrivateKey
    ml_dsa: MLDSA65PrivateKey | None = None
    ml_dsa_pub: bytes | None = None
    ml_dsa_expanded: bytes | None = None  # robot-md's 4032-byte secret key (dilithium-py fallback)

    @property
    def is_hybrid(self) -> bool:
        return self.ml_dsa is not None or (self.ml_dsa_expanded is not None and self.ml_dsa_pub is not None)

    @property
    def public(self) -> PublicKeys:
        ml_pub = self.ml_dsa_pub
        if ml_pub is None and self.ml_dsa is not None:
            ml_pub = self.ml_dsa.public_key().public_bytes_raw()
        return PublicKeys(self.ed25519.public_key(), ml_pub)

    @property
    def pq_kid(self) -> str | None:
        return self.public.pq_kid

    def ed25519_raw_secret(self) -> bytes:
        return self.ed25519.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )

    def _ml_sign(self, msg: bytes) -> bytes:
        if self.ml_dsa is not None:
            return self.ml_dsa.sign(msg)
        if self.ml_dsa_expanded is not None:
            try:
                from dilithium_py.ml_dsa import ML_DSA_65  # type: ignore[import-not-found]
            except ImportError as exc:  # pragma: no cover - optional dependency
                raise LegacySigningKeyError(
                    "this key stores the ML-DSA-65 half as an expanded secret key; install dilithium-py "
                    "or re-save it with a 32-byte seed"
                ) from exc
            return bytes(ML_DSA_65.sign(self.ml_dsa_expanded, msg, ctx=b"", deterministic=False))
        raise LegacySigningKeyError(
            "signing key is Ed25519 only; new records are signed with pqc-hybrid-v1 "
            "(Ed25519 + ML-DSA-65). Run `robot-gate keys upgrade --key <path>` to add an ML-DSA-65 "
            "half, or `robot-gate keys new` to mint a hybrid key."
        )

    def sign(self, msg: bytes) -> str:
        """Return the ``pqc-hybrid-v1.<ed>.<ml>`` string over ``msg``. Requires a hybrid key."""
        ml_sig = self._ml_sign(msg)
        return encode_hybrid(self.ed25519.sign(msg), ml_sig)

    def sign_ed25519_only(self, msg: bytes) -> bytes:
        """Raw Ed25519 signature. Only for protocols that are defined as Ed25519 (for example a
        proof that a domain controls an Ed25519 kid); never for records."""
        return self.ed25519.sign(msg)

    def to_json(self) -> dict[str, Any]:
        if self.ml_dsa is None:
            raise LegacySigningKeyError("only hybrid keys are written as JSON key files")
        pub = self.public
        return {
            "kind": KEY_KIND_PRIVATE,
            "profile": PROFILE_HYBRID,
            "pq_kid": pub.pq_kid,
            "ed25519": {"pub": b64(pub.ed25519_raw), "sec": b64(self.ed25519_raw_secret())},
            "ml_dsa": {"pub": b64(pub.ml_dsa_pub or b""), "seed": b64(self.ml_dsa.private_bytes_raw())},
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }


def generate_signing_key(ed25519: Ed25519PrivateKey | None = None) -> SigningKey:
    ml = MLDSA65PrivateKey.generate()
    return SigningKey(ed25519 or Ed25519PrivateKey.generate(), ml, ml.public_key().public_bytes_raw())


def _read_source(src: Path | str | bytes | Mapping[str, Any]) -> Mapping[str, Any] | bytes:
    if isinstance(src, Mapping):
        return src
    if isinstance(src, bytes):
        data = src
    elif isinstance(src, str) and ("BEGIN " in src or src.lstrip().startswith("{")):
        data = src.encode("utf-8")
    else:
        data = Path(src).expanduser().read_bytes()
    stripped = data.lstrip()
    if stripped.startswith(b"{"):
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"key file is not valid JSON: {exc}") from exc
        if not isinstance(obj, Mapping):
            raise ValueError("key file JSON must be an object")
        return obj
    return data


def _ml_pub_from_json(doc: Mapping[str, Any]) -> bytes | None:
    ml = doc.get("ml_dsa")
    if not isinstance(ml, Mapping) or not ml.get("pub"):
        return None
    pub = decode_b64_any(str(ml["pub"]))
    if len(pub) != MLDSA65_PUB_BYTES:
        raise ValueError(f"ml_dsa.pub is {len(pub)} bytes, expected {MLDSA65_PUB_BYTES} (ML-DSA-65)")
    declared = doc.get("pq_kid")
    if declared and str(declared) != pq_kid_from_pub(pub):
        raise ValueError(f"pq_kid {declared!r} does not match the ML-DSA-65 public key ({pq_kid_from_pub(pub)})")
    return pub


def load_signing_key(src: Path | str | bytes | Mapping[str, Any]) -> SigningKey:
    """Load a private key: hybrid JSON key file, robot-md key file, or a legacy Ed25519 PEM."""
    raw = _read_source(src)
    if isinstance(raw, bytes):
        priv = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError("private key must be Ed25519 (or a pqc-hybrid-v1 JSON key file)")
        return SigningKey(priv)
    ed = raw.get("ed25519")
    if not isinstance(ed, Mapping) or not ed.get("sec"):
        raise ValueError("key file has no ed25519.sec; this is a public key file, not a signing key")
    ed_sec = decode_b64_any(str(ed["sec"]))
    if len(ed_sec) == 64:  # libsodium-style seed||pub
        ed_sec = ed_sec[:32]
    ed_priv = Ed25519PrivateKey.from_private_bytes(ed_sec)
    if ed.get("pub") and decode_b64_any(str(ed["pub"])) != _ed_raw_pub(ed_priv.public_key()):
        raise ValueError("ed25519.pub does not match ed25519.sec")
    ml = raw.get("ml_dsa")
    if not isinstance(ml, Mapping):
        return SigningKey(ed_priv)
    ml_pub = _ml_pub_from_json(raw)
    if ml.get("seed"):
        seed = decode_b64_any(str(ml["seed"]))
        ml_priv = MLDSA65PrivateKey.from_seed_bytes(seed)
        derived = ml_priv.public_key().public_bytes_raw()
        if ml_pub is not None and derived != ml_pub:
            raise ValueError("ml_dsa.pub does not match ml_dsa.seed")
        return SigningKey(ed_priv, ml_priv, derived)
    if ml.get("sec"):
        expanded = decode_b64_any(str(ml["sec"]))
        if len(expanded) != MLDSA65_EXPANDED_SEC_BYTES or ml_pub is None:
            raise ValueError("ml_dsa.sec must be a 4032-byte ML-DSA-65 secret key with ml_dsa.pub")
        return SigningKey(ed_priv, None, ml_pub, expanded)
    return SigningKey(ed_priv)


def load_public_keys(src: Path | str | bytes | Mapping[str, Any]) -> PublicKeys:
    """Load a public key: hybrid JSON (public or private file), Ed25519 public/private PEM,
    or an Ed25519 OKP JWK (optionally carrying ``pqc_public_key``)."""
    raw = _read_source(src)
    if isinstance(raw, bytes):
        try:
            pub = serialization.load_pem_public_key(raw)
        except ValueError:
            priv = serialization.load_pem_private_key(raw, password=None)
            pub = priv.public_key()
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("public key is not Ed25519")
        return PublicKeys(pub)
    if raw.get("kty") == "OKP":
        if raw.get("crv") != "Ed25519" or not raw.get("x"):
            raise ValueError("JWK must be an Ed25519 OKP key")
        ed_pub = Ed25519PublicKey.from_public_bytes(decode_b64_any(str(raw["x"])))
        ml_pub = None
        if raw.get("pqc_public_key"):
            ml_pub = decode_b64_any(str(raw["pqc_public_key"]))
            if len(ml_pub) != MLDSA65_PUB_BYTES:
                raise ValueError("pqc_public_key is not an ML-DSA-65 public key")
            if raw.get("pq_kid") and str(raw["pq_kid"]) != pq_kid_from_pub(ml_pub):
                raise ValueError("pq_kid does not match pqc_public_key")
        return PublicKeys(ed_pub, ml_pub)
    ed = raw.get("ed25519")
    if not isinstance(ed, Mapping):
        raise ValueError("key file has no ed25519 member")
    if ed.get("pub"):
        ed_pub = Ed25519PublicKey.from_public_bytes(decode_b64_any(str(ed["pub"])))
    elif ed.get("sec"):
        ed_pub = load_signing_key(raw).ed25519.public_key()
    else:
        raise ValueError("key file has no ed25519.pub")
    ml_pub = _ml_pub_from_json(raw)
    if ml_pub is None and isinstance(raw.get("ml_dsa"), Mapping) and raw["ml_dsa"].get("seed"):
        ml_pub = load_signing_key(raw).ml_dsa_pub
    return PublicKeys(ed_pub, ml_pub)


def try_load_public_keys(src: Any) -> tuple[PublicKeys | None, str | None]:
    if src is None:
        return None, "no public key given"
    try:
        if isinstance(src, (str, Path)) and not isinstance(src, Mapping):
            s = str(src)
            if "BEGIN " not in s and not s.lstrip().startswith("{") and not Path(s).expanduser().exists():
                return None, f"public key not found: {src}"
        return load_public_keys(src), None
    except Exception as exc:  # noqa: BLE001 - surface the reason
        return None, f"public key unreadable: {exc}"


def write_key_files(key: SigningKey, private_key_path: Path, public_key_path: Path | None) -> None:
    """Write the private key JSON (mode 0600) and the public key JSON."""
    from .secret_modes import make_private_dir

    private_key_path = Path(private_key_path)
    # A key folder the gate creates is owner-only (0700); an existing one is left as it is.
    make_private_dir(private_key_path.parent)
    data = (json.dumps(key.to_json(), indent=2) + "\n").encode("utf-8")
    fd = os.open(private_key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(private_key_path, 0o600)
    if public_key_path is not None:
        public_key_path = Path(public_key_path)
        public_key_path.parent.mkdir(parents=True, exist_ok=True)
        public_key_path.write_text(json.dumps(key.public.to_json(), indent=2) + "\n", encoding="utf-8")


def generate_keypair_files(private_key_path: Path, public_key_path: Path) -> SigningKey:
    key = generate_signing_key()
    write_key_files(key, private_key_path, public_key_path)
    return key


def upgrade_key_file(private_key_path: Path, public_key_path: Path | None = None) -> SigningKey:
    """Add an ML-DSA-65 half to an existing Ed25519 key, keeping the Ed25519 half (and so its kid).

    The file is rewritten in place as a pqc-hybrid-v1 JSON key file. Returns the hybrid key.
    An already-hybrid key is returned unchanged.
    """
    key = load_signing_key(Path(private_key_path))
    if key.ml_dsa is not None:
        return key
    if key.is_hybrid:
        raise ValueError("key already has an ML-DSA-65 half (expanded form); nothing to upgrade")
    hybrid = generate_signing_key(key.ed25519)
    write_key_files(hybrid, Path(private_key_path), public_key_path)
    return hybrid


def looks_like_private_key_json(obj: Any) -> bool:
    """True if a parsed JSON value carries private key material (hybrid key file or private JWK)."""
    if isinstance(obj, Mapping):
        ed = obj.get("ed25519")
        if isinstance(ed, Mapping) and ed.get("sec"):
            return True
        ml = obj.get("ml_dsa")
        if isinstance(ml, Mapping) and (ml.get("seed") or ml.get("sec")):
            return True
        if obj.get("kind") == KEY_KIND_PRIVATE:
            return True
        if obj.get("kty") in {"OKP", "AKP"} and (obj.get("d") or obj.get("priv")):
            return True
        return any(looks_like_private_key_json(v) for v in obj.values())
    if isinstance(obj, list):
        return any(looks_like_private_key_json(v) for v in obj)
    return False


# --------------------------------------------------------------------------------------
# verification
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    profile: str | None
    reason: str

    @property
    def classical_only(self) -> bool:
        return self.ok and self.profile == PROFILE_ED25519

    @property
    def note(self) -> str:
        if not self.ok:
            return self.reason
        return HYBRID_NOTE if self.profile == PROFILE_HYBRID else CLASSICAL_NOTE

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "profile": self.profile, "reason": self.reason, "classical_only": self.classical_only}


def verify(
    pub: PublicKeys,
    msg: bytes,
    value: str | None,
    *,
    alg: str | None = None,
    require_pq: bool = False,
    pq_kid: str | None = None,
) -> VerifyResult:
    """Verify ``value`` over ``msg`` with the no-downgrade policy.

    ``alg`` is the record's declared algorithm (``pqc-hybrid-v1``, ``ed25519``/``Ed25519`` or None).
    ``pq_kid``, when the record carries one, must match the key's.
    """
    if not value or not isinstance(value, str):
        return VerifyResult(False, None, "signature missing")
    declared_hybrid = alg == PROFILE_HYBRID
    if declared_hybrid or is_hybrid_value(value):
        if declared_hybrid and not is_hybrid_value(value):
            return VerifyResult(False, PROFILE_HYBRID, "alg is pqc-hybrid-v1 but the value is not a pqc-hybrid-v1 string")
        if alg is not None and not declared_hybrid:
            return VerifyResult(False, PROFILE_HYBRID, f"alg {alg!r} does not match a pqc-hybrid-v1 value")
        try:
            ed_sig, ml_sig = split_hybrid(value)
        except ValueError as exc:
            return VerifyResult(False, PROFILE_HYBRID, f"pqc-hybrid-v1 signature malformed: {exc}")
        if pub.ml_dsa_pub is None:
            return VerifyResult(
                False,
                PROFILE_HYBRID,
                "pqc-hybrid-v1 signature needs the signer's ML-DSA-65 public key; the key given is Ed25519 only",
            )
        if pq_kid is not None and pq_kid != pub.pq_kid:
            return VerifyResult(False, PROFILE_HYBRID, f"pq_kid {pq_kid!r} does not match the key ({pub.pq_kid})")
        try:
            pub.ed25519.verify(ed_sig, msg)
        except InvalidSignature:
            return VerifyResult(False, PROFILE_HYBRID, "Ed25519 half invalid (tampering detected)")
        try:
            MLDSA65PublicKey.from_public_bytes(pub.ml_dsa_pub).verify(ml_sig, msg)
        except InvalidSignature:
            return VerifyResult(False, PROFILE_HYBRID, "ML-DSA-65 half invalid (tampering detected)")
        return VerifyResult(True, PROFILE_HYBRID, f"ok ({PROFILE_HYBRID}: {HYBRID_NOTE})")

    if alg is not None and alg not in LEGACY_ALGS:
        return VerifyResult(False, None, f"unsupported signature alg {alg!r}")
    if require_pq:
        return VerifyResult(
            False, PROFILE_ED25519, "Ed25519-only signature rejected: --require-pq needs pqc-hybrid-v1 (ML-DSA-65 + Ed25519)"
        )
    if pub.is_hybrid:
        return VerifyResult(
            False,
            PROFILE_ED25519,
            "downgrade rejected: the signer's key has an ML-DSA-65 half, so an Ed25519-only signature from it is not accepted",
        )
    try:
        sig = decode_b64_any(value)
    except ValueError:
        return VerifyResult(False, PROFILE_ED25519, "Ed25519 signature malformed base64 (tampering detected)")
    if len(sig) != ED25519_SIG_BYTES:
        return VerifyResult(False, PROFILE_ED25519, f"Ed25519 signature is {len(sig)} bytes, expected 64")
    try:
        pub.ed25519.verify(sig, msg)
    except InvalidSignature:
        return VerifyResult(False, PROFILE_ED25519, "Ed25519 signature invalid (tampering detected)")
    return VerifyResult(True, PROFILE_ED25519, f"ok ({PROFILE_ED25519}: {CLASSICAL_NOTE})")


def verify_any(
    pub: PublicKeys, msgs: list[bytes], value: str | None, **kw: Any
) -> VerifyResult:
    """Try ``verify`` over several candidate messages; first success wins, else the first failure."""
    first: VerifyResult | None = None
    for m in msgs:
        res = verify(pub, m, value, **kw)
        if res.ok:
            return res
        first = first or res
    return first or VerifyResult(False, None, "no message to verify")


def describe(profile: str | None) -> str:
    """Human-facing label for a verified profile."""
    if profile == PROFILE_HYBRID:
        return "pqc-hybrid-v1 (ML-DSA-65 + Ed25519)"
    if profile == PROFILE_ED25519:
        return "ed25519 (classical signature only)"
    return "unsigned"


# --------------------------------------------------------------------------------------
# signature-list entries ({alg, kid, pq_kid, sig}) on whole JSON documents
# (passports, Envelope 0.2): the slot bounded-embodiment defines, the same signing input
# (RFC 8785 canonical JSON of the document without its top-level ``signature``).
# --------------------------------------------------------------------------------------


def jwk_thumbprint(public_okp_x: str) -> str:
    """RFC 7638 thumbprint of an Ed25519 OKP JWK (base64url, no padding)."""
    members = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": public_okp_x}, separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(members.encode("utf-8")).digest())


def doc_signing_input(doc: Mapping[str, Any]) -> bytes:
    from bounded_embodiment.canonical import canonicalize

    return canonicalize({k: v for k, v in doc.items() if k != "signature"})


ML_DSA_65_ALG = "ML-DSA-65"


def akp_thumbprint(ml_dsa_pub: bytes) -> str:
    """RFC 7638 thumbprint of an ML-DSA-65 AKP JWK (bounded-embodiment's kid for ML-DSA-65 keys)."""
    members = json.dumps(
        {"alg": ML_DSA_65_ALG, "kty": "AKP", "pub": b64url(ml_dsa_pub)}, separators=(",", ":"), sort_keys=True
    )
    return b64url(hashlib.sha256(members.encode("utf-8")).digest())


def sign_doc(doc: Mapping[str, Any], key: SigningKey, *, split: bool = False) -> tuple[dict[str, Any], str]:
    """Sign a whole JSON document in its ``signature`` list. Returns (signed copy, Ed25519 kid).

    Default: one entry ``{"alg": "pqc-hybrid-v1", "kid", "pq_kid", "sig": "pqc-hybrid-v1.<ed>.<ml>"}``.

    ``split=True`` writes the same two signatures as two bounded-embodiment entries,
    ``{"alg": "Ed25519", ...}`` and ``{"alg": "ML-DSA-65", "kid": <AKP thumbprint>, ...}``. Use it for
    Envelope 0.2 documents, whose schema allows only alg/kid/sig members with base64url values.
    `verify_doc` treats the pair as one pqc-hybrid-v1 signature and requires both.
    """
    import copy

    existing = doc.get("signature", [])
    if not isinstance(existing, list):
        raise ValueError("the document's signature member is not a list of signature entries")
    pub = key.public
    kid = jwk_thumbprint(b64url(pub.ed25519_raw))
    msg = doc_signing_input(doc)
    if split:
        if not key.is_hybrid or pub.ml_dsa_pub is None:
            key._ml_sign(msg)  # raises LegacySigningKeyError
        ed_sig, ml_sig = split_hybrid(key.sign(msg))
        entries = [
            {"alg": "Ed25519", "kid": kid, "sig": b64url(ed_sig)},
            {"alg": ML_DSA_65_ALG, "kid": akp_thumbprint(pub.ml_dsa_pub or b""), "sig": b64url(ml_sig)},
        ]
    else:
        entries = [{"alg": PROFILE_HYBRID, "kid": kid, "pq_kid": pub.pq_kid, "sig": key.sign(msg)}]
    signed = copy.deepcopy(dict(doc))
    signed["signature"] = copy.deepcopy(existing) + entries
    return signed, kid


@dataclass(frozen=True)
class DocVerifyResult:
    ok: bool
    profile: str | None
    signer_kids: list[str]
    errors: list[str]

    @property
    def classical_only(self) -> bool:
        return self.ok and self.profile == PROFILE_ED25519


def verify_doc(
    doc: Mapping[str, Any],
    keyring: Mapping[str, Any],
    *,
    require_pq: bool = False,
) -> DocVerifyResult:
    """Verify the ``signature`` list of ``doc`` against ``{Ed25519 kid: public key}``.

    Keyring values may be OKP JWKs (with ``pqc_public_key`` for hybrid keys), key-0.1 entries
    (``public_jwk``), key-file JSON, PEM, or :class:`PublicKeys`. Entries by kids not in the
    keyring are ignored. For each known signer: a ``pqc-hybrid-v1`` entry needs both halves; an
    ``Ed25519`` entry paired with an ``ML-DSA-65`` entry by the same key's AKP kid counts as one
    hybrid signature (both must verify); a lone Ed25519 entry is classical only and is rejected
    when the key has an ML-DSA-65 half or ``require_pq`` is set. At least one signer must verify.
    """
    entries = doc.get("signature")
    if not isinstance(entries, list) or not entries:
        return DocVerifyResult(False, None, [], ["document is unsigned (no signature entries)"])
    msg = doc_signing_input(doc)
    errors: list[str] = []
    verified: list[tuple[str, str]] = []
    pubs: dict[str, PublicKeys] = {}
    for kid, raw in keyring.items():
        if isinstance(raw, Mapping) and isinstance(raw.get("public_jwk"), Mapping):
            raw = raw["public_jwk"]
        try:
            pubs[kid] = raw if isinstance(raw, PublicKeys) else load_public_keys(raw)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"key {kid} unusable: {exc}")
    akp_kids = {akp_thumbprint(p.ml_dsa_pub): k for k, p in pubs.items() if p.ml_dsa_pub is not None}
    ml_entries: dict[str, str] = {}
    for i, entry in enumerate(entries):
        if isinstance(entry, Mapping) and entry.get("alg") == ML_DSA_65_ALG and entry.get("kid") in akp_kids:
            if not isinstance(entry.get("sig"), str):
                errors.append(f"signature[{i}] ML-DSA-65 entry has no sig")
                continue
            ml_entries[akp_kids[str(entry["kid"])]] = str(entry["sig"])
    paired: set[str] = set()
    for i, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            errors.append(f"signature[{i}] is not an object")
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or kid not in pubs:
            continue
        pub = pubs[kid]
        alg = entry.get("alg")
        sig = entry.get("sig") if isinstance(entry.get("sig"), str) else None
        if alg in LEGACY_ALGS and kid in ml_entries and sig:
            alg, sig = PROFILE_HYBRID, f"{HYBRID_PREFIX}{sig}.{ml_entries[kid]}"
            paired.add(kid)
        res = verify(
            pub,
            msg,
            sig,
            alg=str(alg) if alg is not None else None,
            require_pq=require_pq,
            pq_kid=entry.get("pq_kid") if isinstance(entry.get("pq_kid"), str) else None,
        )
        if res.ok:
            verified.append((kid, res.profile or ""))
        else:
            errors.append(f"signature[{i}] by {kid}: {res.reason}")
    for kid in ml_entries:
        if kid not in paired:
            errors.append(f"ML-DSA-65 entry for {kid} has no matching Ed25519 entry; both halves are required")
    if not verified and not errors:
        errors.append("no signature by a key in the keyring")
    ok = bool(verified) and not errors
    profile = None
    if verified:
        profile = PROFILE_HYBRID if all(p == PROFILE_HYBRID for _, p in verified) else PROFILE_ED25519
    return DocVerifyResult(ok, profile, [k for k, _ in verified], errors)

__all__ = [
    "DocVerifyResult",
    "ML_DSA_65_ALG",
    "akp_thumbprint",
    "doc_signing_input",
    "jwk_thumbprint",
    "sign_doc",
    "verify_doc",
    "CLASSICAL_NOTE",
    "HYBRID_NOTE",
    "LEGACY_ALGS",
    "LegacySigningKeyError",
    "PROFILE_ED25519",
    "PROFILE_HYBRID",
    "PublicKeys",
    "SigningKey",
    "VerifyResult",
    "b64",
    "b64url",
    "decode_b64_any",
    "describe",
    "encode_hybrid",
    "generate_keypair_files",
    "generate_signing_key",
    "is_hybrid_value",
    "load_public_keys",
    "load_signing_key",
    "looks_like_private_key_json",
    "pq_kid_from_pub",
    "split_hybrid",
    "try_load_public_keys",
    "upgrade_key_file",
    "verify",
    "verify_any",
    "write_key_files",
]
