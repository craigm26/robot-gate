"""Multi-Robot Interoperability, Leader-Follower Accountability & Spatial Zone Lease Engine.

Implements the Envelope 0.3 multi-robot foundation under strict Zero Implicit Trust
("Leaders Propose; Followers Gate"):

  1. TrustedPeer        : Registered peer identity, public key (ML-DSA-65 + Ed25519), action allowlist,
                          trust cap, and revocation flag.
  2. IntentProposal     : Canonical RFC 8785 JCS leader proposal signed with ML-DSA-65 + Ed25519 (pqc-hybrid-v1)
                          (`graft.intent_proposal/0.3`), carrying `leader_world_model_sha256`,
                          unique `nonce`, and monotonic/TTL expiry bounds.
  3. CausalReceipt &
     DelegationGate     : Follower-side fail-closed gate verifying target, peer trust,
                          pqc-hybrid-v1 signature, replay nonce, expiry, leader demotion state,
                          action scope, and follower-local bounds/policy, emitting a
                          follower-signed `CausalReceipt` linked to `parent_proposal_sha256`
                          and appending `delegation.evaluated` to the SHA-256 audit chain.
  4. verify_causal_chain: Offline verifier reconstructing cross-robot dual-signed custody.
  5. ZoneLease &
     ZoneLeaseManager   : Monotonic-clock (NTP jump immune) shared-space mutual-exclusion
                          leases clamped to 500..5000 ms that fail closed back to hard
                          Keep-Out on expiry, release, partition, or holder revocation.

Mandatory Safety Boundary:
  Software leases, dual-signed proposals, and causal receipts claim 0 PL/SIL credit
  under ISO 13849-1 / IEC 62061 and must always pair with an ISO 10218-2 safety-rated
  PLC / zone interlock and cell-wide hardwired ISO 13850 emergency-stop circuits.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from . import pqsig
from .audit import append_audit_record
from .bounded_bridge import canonical_json_bytes, sha256_canonical

# --------------------------------------------------------------------------- Schemas & Constants
INTENT_PROPOSAL_SCHEMA = "graft.intent_proposal/0.3"
CAUSAL_RECEIPT_SCHEMA = "graft.causal_receipt/0.3"
ZONE_LEASE_SNAPSHOT_SCHEMA = "graft.zone_leases/0.3"
ZONE_LEASE_JOURNAL_SCHEMA = "graft.zone_lease_journal/0.3"
ZONE_LEASE_JOURNAL_FILENAME = "zone_leases.json"
ERR_ZONE_LEASE_DAEMON_RESTART = "DAEMON_RESTART_KEEP_OUT"
TRUSTED_PEERS_SCHEMA = "graft.trusted_peers/0.3"
TRUSTED_PEERS_FILENAME = "trusted_peers.json"

VALID_PEER_ROLES: tuple[str, ...] = ("leader", "follower", "peer")
DEFAULT_TRUSTED_PEER_ACTIONS: tuple[str, ...] = (
    "arm.move_bounded",
    "handoff.accept",
    "status.report",
    "arm.state",
    "tool.grip",
    "tool.release",
)

MIN_ZONE_LEASE_TTL_MS = 500
MAX_ZONE_LEASE_TTL_MS = 5000
DEFAULT_ZONE_LEASE_TTL_MS = 2000

ISO_13850_INTEROP_SAFETY_BOUNDARY = (
    "Software multi-robot delegation receipts and spatial ZoneLeases claim strictly "
    "0 PL/SIL credit (ISO 13849-1 / IEC 62061). They are deterministic software "
    "accountability and coordination guardrails and MUST always be paired with an "
    "ISO 10218-2 safety-rated PLC zone interlock and cell-wide hardwired ISO 13850 "
    "emergency-stop circuits."
)

# Deterministic deny / reason codes
OK_ALLOW = "OK"
ERR_MALFORMED_PROPOSAL = "ERR_MALFORMED_PROPOSAL"
ERR_TARGET_MISMATCH = "ERR_TARGET_MISMATCH"
ERR_UNTRUSTED_PEER = "ERR_UNTRUSTED_PEER"
ERR_INVALID_SIGNATURE = "ERR_INVALID_SIGNATURE"
ERR_SCOPE_DENIED = "ERR_SCOPE_DENIED"
ERR_PROPOSAL_EXPIRED = "ERR_PROPOSAL_EXPIRED"
ERR_REPLAY_NONCE = "ERR_REPLAY_NONCE"
ERR_LEADER_DEMOTED = "ERR_LEADER_DEMOTED"
ERR_LOCAL_GATE_DENIED = "ERR_LOCAL_GATE_DENIED"

ERR_ZONE_LEASE_CONFLICT = "ERR_ZONE_LEASE_CONFLICT"
ERR_ZONE_LEASE_NOT_FOUND = "ERR_ZONE_LEASE_NOT_FOUND"
ERR_ZONE_LEASE_UNAUTHORIZED = "ERR_ZONE_LEASE_UNAUTHORIZED"
ERR_ZONE_LEASE_EXPIRED = "ERR_ZONE_LEASE_EXPIRED"
ERR_ZONE_LEASE_REVOKED = "ERR_ZONE_LEASE_REVOKED"
ERR_ZONE_UNDECLARED = "ERR_ZONE_UNDECLARED"

_MAX_FUTURE_CLOCK_SKEW_MS = 30_000


# --------------------------------------------------------------------------- Time & Crypto Helpers
def current_utc_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def current_epoch_ms() -> int:
    return int(time.time() * 1000)


def current_monotonic_ms() -> int:
    return time.monotonic_ns() // 1_000_000


def generate_signing_keypair_text() -> tuple[str, str]:
    """Mint a pqc-hybrid-v1 key (Ed25519 + ML-DSA-65) as (private key JSON, public key JSON) strings.

    Every `*_pem` parameter in this module accepts this key-file JSON text as well as a legacy
    Ed25519 PEM; the names are kept so existing trusted_peers.json files keep loading.
    """
    key = pqsig.generate_signing_key()
    return json.dumps(key.to_json(), sort_keys=True), json.dumps(key.public.to_json(), sort_keys=True)


# Old name kept for callers: now mints a hybrid key too.
generate_ed25519_keypair_pem = generate_signing_keypair_text


def _pem_to_bytes(key_pem: str | bytes | Path) -> bytes:
    if isinstance(key_pem, Path):
        return key_pem.read_bytes()
    if isinstance(key_pem, bytes):
        return key_pem
    if isinstance(key_pem, str):
        return key_pem.encode("utf-8")
    raise TypeError(f"Unsupported PEM key input type: {type(key_pem).__name__}")


def _load_signing_key(private_key_pem: str | bytes | Path) -> pqsig.SigningKey:
    return pqsig.load_signing_key(_pem_to_bytes(private_key_pem))


def _load_public_keys(public_key_pem: str | bytes | Path) -> pqsig.PublicKeys:
    return pqsig.load_public_keys(_pem_to_bytes(public_key_pem))


def _public_key_text(pub: pqsig.PublicKeys) -> str:
    """Normalized public key text: key-file JSON for hybrid keys, SPKI PEM for legacy Ed25519."""
    if pub.is_hybrid:
        return json.dumps(pub.to_json(), sort_keys=True)
    return pub.to_pem().decode("utf-8")


def _sign_body(body: dict[str, Any], private_key_pem: str | bytes | Path) -> str:
    """pqc-hybrid-v1 signature (Ed25519 + ML-DSA-65) over RFC 8785 JCS canonical bytes."""
    key = _load_signing_key(private_key_pem)
    return key.sign(canonical_json_bytes(body))


def _verify_body(
    body: dict[str, Any],
    signature_b64: str | None,
    public_key_pem: str | bytes | Path,
    *,
    require_pq: bool = False,
) -> tuple[bool, str]:
    """Fail-closed signature verification over RFC 8785 JCS canonical bytes (no downgrade)."""
    if not signature_b64 or not isinstance(signature_b64, str):
        return False, "missing signature_b64"
    try:
        pub = _load_public_keys(public_key_pem)
    except Exception as exc:
        return False, f"public key unreadable for signature verification: {exc}"
    try:
        raw_bytes = canonical_json_bytes(body)
    except Exception as exc:
        return False, f"body cannot be canonicalized (RFC 8785 JCS): {exc}"
    res = pqsig.verify(pub, raw_bytes, signature_b64, require_pq=require_pq)
    if not res.ok:
        return False, f"signature rejected (forgery, tampering or downgrade): {res.reason}"
    return True, res.reason


def _record_audit(
    audit_chain: Path | str | list[dict[str, Any]] | Callable[..., Any] | None,
    *,
    event: str,
    decision: str,
    details: dict[str, Any],
) -> None:
    if audit_chain is None:
        return
    if isinstance(audit_chain, (Path, str)):
        append_audit_record(Path(audit_chain), event=event, decision=decision, details=details)
    elif isinstance(audit_chain, list):
        entry = {
            "ts": current_utc_iso(),
            "event": event,
            "decision": decision,
            "details": details,
        }
        entry["hash"] = sha256_canonical(entry)
        audit_chain.append(entry)
    elif callable(audit_chain):
        audit_chain(event=event, decision=decision, details=details)


# --------------------------------------------------------------------------- 1. TrustedPeer
@dataclass(frozen=True)
class TrustedPeer:
    """Registered peer robot identity and authorization scope on a follower's trust ring."""

    peer_id: str
    key_id: str
    public_key_pem: str
    allowed_actions: tuple[str, ...] = ()
    max_trust_level: str = "L2_SUPERVISED_CHAIN"
    revoked: bool = False
    role: str = "leader"

    def __post_init__(self) -> None:
        if not isinstance(self.allowed_actions, tuple):
            if isinstance(self.allowed_actions, str):
                object.__setattr__(self, "allowed_actions", (self.allowed_actions,))
            else:
                object.__setattr__(self, "allowed_actions", tuple(str(a) for a in self.allowed_actions))
        role_norm = str(self.role or "leader").strip().lower()
        if role_norm not in VALID_PEER_ROLES:
            raise ValueError(
                f"Invalid TrustedPeer role {self.role!r}; expected one of {', '.join(VALID_PEER_ROLES)}"
            )
        object.__setattr__(self, "role", role_norm)

    def to_dict(self, *, include_public_key: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "peer_id": self.peer_id,
            "key_id": self.key_id,
            "role": self.role,
            "allowed_actions": list(self.allowed_actions),
            "max_trust_level": self.max_trust_level,
            "revoked": self.revoked,
        }
        if include_public_key:
            out["public_key_pem"] = self.public_key_pem
        return out


def _normalize_allowed_actions(
    raw_actions: Any,
    *,
    default_actions: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    if raw_actions is None:
        return tuple(default_actions) if default_actions is not None else ()
    if isinstance(raw_actions, str):
        parts = [p.strip() for p in raw_actions.split(",") if p.strip()]
        return tuple(parts)
    if isinstance(raw_actions, (list, tuple)):
        out: list[str] = []
        for item in raw_actions:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(f"allowed_actions/scopes entries must be non-empty strings (got {item!r})")
            out.append(item.strip())
        return tuple(out)
    raise ValueError(f"allowed_actions/scopes must be a list of strings (got {type(raw_actions).__name__})")


def _maybe_json(text: str) -> Any:
    try:
        return json.loads(text) if text.lstrip().startswith("{") else None
    except ValueError:
        return None


def parse_trusted_peer(
    raw: dict[str, Any],
    *,
    default_actions: tuple[str, ...] | None = None,
    base_dir: Path | None = None,
) -> TrustedPeer:
    """Strictly validate and parse a trusted peer entry (fail-closed on malformed keys/fields)."""
    if not isinstance(raw, dict):
        raise ValueError(f"TrustedPeer entry must be a mapping/object (got {type(raw).__name__})")

    raw_peer_id = raw.get("peer_id")
    if not isinstance(raw_peer_id, str) or not raw_peer_id.strip():
        raise ValueError("TrustedPeer entry missing non-empty string 'peer_id'")
    peer_id = raw_peer_id.strip()
    if any(ch in peer_id for ch in ("\n", "\r", "\x00")):
        raise ValueError("TrustedPeer 'peer_id' must not contain control characters")

    raw_key_id = raw.get("key_id", "")
    if raw_key_id is None:
        key_id = ""
    elif isinstance(raw_key_id, str):
        key_id = raw_key_id.strip()
    else:
        raise ValueError(f"TrustedPeer '{peer_id}' key_id must be a string")

    raw_role = raw.get("role", "leader")
    if not isinstance(raw_role, str) or raw_role.strip().lower() not in VALID_PEER_ROLES:
        raise ValueError(
            f"TrustedPeer '{peer_id}' has invalid role {raw_role!r}; "
            f"expected one of {', '.join(VALID_PEER_ROLES)}"
        )
    role = raw_role.strip().lower()

    raw_pub = raw.get("public_key_pem")
    if raw_pub is None:
        raw_pub = raw.get("pubkey_pem")
    if raw_pub is None and isinstance(raw.get("public_key"), dict):
        raw_pub = json.dumps(raw["public_key"])
    if raw_pub is None:
        raw_file = raw.get("public_key_file") or raw.get("pubkey_file")
        if raw_file is not None:
            if not isinstance(raw_file, str) or not raw_file.strip():
                raise ValueError(f"TrustedPeer '{peer_id}' pubkey_file must be a non-empty path")
            p = Path(raw_file.strip())
            if not p.is_absolute() and base_dir is not None:
                p = (base_dir / p).resolve()
            if not p.is_file():
                raise ValueError(f"TrustedPeer '{peer_id}' public key file not found: {p}")
            try:
                raw_pub = p.read_text(encoding="utf-8")
            except OSError as exc:
                raise ValueError(f"TrustedPeer '{peer_id}' public key file unreadable: {exc}") from exc

    if not isinstance(raw_pub, str) or not raw_pub.strip():
        raise ValueError(f"TrustedPeer '{peer_id}' missing 'public_key_pem' (or 'public_key')")

    if pqsig.looks_like_private_key_json(raw_pub if not isinstance(raw_pub, str) else _maybe_json(raw_pub)):
        raise ValueError(f"TrustedPeer '{peer_id}' public key field contains private key material")
    try:
        normalized_pem = _public_key_text(_load_public_keys(raw_pub))
    except Exception as exc:
        raise ValueError(f"TrustedPeer '{peer_id}' has invalid public key: {exc}") from exc

    if "allowed_actions" in raw:
        actions = _normalize_allowed_actions(raw.get("allowed_actions"), default_actions=default_actions)
    elif "scopes" in raw:
        actions = _normalize_allowed_actions(raw.get("scopes"), default_actions=default_actions)
    else:
        actions = tuple(default_actions) if default_actions is not None else ()

    raw_max_trust = raw.get("max_trust_level", "L2_SUPERVISED_CHAIN")
    if not isinstance(raw_max_trust, str) or not raw_max_trust.strip():
        raise ValueError(f"TrustedPeer '{peer_id}' max_trust_level must be a non-empty string")
    max_trust_level = raw_max_trust.strip()

    raw_revoked = raw.get("revoked", False)
    if not isinstance(raw_revoked, bool):
        raise ValueError(f"TrustedPeer '{peer_id}' revoked must be a boolean")

    return TrustedPeer(
        peer_id=peer_id,
        key_id=key_id,
        public_key_pem=normalized_pem,
        allowed_actions=actions,
        max_trust_level=max_trust_level,
        revoked=raw_revoked,
        role=role,
    )


def load_trusted_peers_from_entries(
    entries: Any,
    *,
    source_label: str,
    base_dir: Path | None = None,
    default_actions: tuple[str, ...] | None = None,
) -> tuple[dict[str, TrustedPeer], list[str]]:
    """Parse a list of peer dicts fail-closed: valid peers are returned, malformed entries rejected."""
    if entries is None:
        return {}, []
    if not isinstance(entries, list):
        return {}, [f"{source_label}: expected a list of trusted peer objects"]

    peers: dict[str, TrustedPeer] = {}
    errors: list[str] = []
    for idx, entry in enumerate(entries):
        try:
            peer = parse_trusted_peer(entry, default_actions=default_actions, base_dir=base_dir)
        except Exception as exc:
            errors.append(f"{source_label}[{idx}]: {exc}")
            continue
        peers[peer.peer_id] = peer
    return peers, errors


def load_trusted_peers_from_manifest_data(
    manifest_data: dict[str, Any],
    *,
    base_dir: Path | None = None,
) -> tuple[dict[str, TrustedPeer], list[str]]:
    """Load and validate optional `trusted_peers` list from parsed ROBOT.md frontmatter."""
    if not isinstance(manifest_data, dict) or "trusted_peers" not in manifest_data:
        return {}, []
    return load_trusted_peers_from_entries(
        manifest_data.get("trusted_peers"),
        source_label="ROBOT.md:trusted_peers",
        base_dir=base_dir,
        default_actions=None,
    )


def load_trusted_peers_file(
    path: Path,
    *,
    base_dir: Path | None = None,
) -> tuple[dict[str, TrustedPeer], list[str]]:
    """Load and validate `.robot-gate/trusted_peers.json` fail-closed on malformed JSON or entries."""
    if not path.exists():
        return {}, []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {}, [f"{path.name}: unreadable or malformed JSON ({exc})"]

    resolved_base = base_dir if base_dir is not None else path.parent.parent
    if isinstance(raw, list):
        entries = raw
    elif isinstance(raw, dict):
        if "peers" in raw:
            entries = raw["peers"]
        elif "trusted_peers" in raw:
            entries = raw["trusted_peers"]
        else:
            return {}, [f"{path.name}: JSON object must contain 'peers' list"]
    else:
        return {}, [f"{path.name}: expected JSON object or list"]

    return load_trusted_peers_from_entries(
        entries,
        source_label=path.name,
        base_dir=resolved_base,
        default_actions=None,
    )


def save_trusted_peers_file(
    path: Path,
    peers: dict[str, TrustedPeer] | Iterable[TrustedPeer],
) -> Path:
    """Persist validated trusted peers to `.robot-gate/trusted_peers.json`."""
    if isinstance(peers, dict):
        peer_list = [peers[k] for k in sorted(peers.keys())]
    else:
        peer_list = sorted(peers, key=lambda p: p.peer_id)

    payload = {
        "schema": TRUSTED_PEERS_SCHEMA,
        "updated_at_utc": current_utc_iso(),
        "peers": [p.to_dict(include_public_key=True) for p in peer_list],
        "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp_path.replace(path)
    return path


def upsert_trusted_peer_file(
    path: Path,
    peer: TrustedPeer,
    *,
    base_dir: Path | None = None,
) -> tuple[Path, dict[str, TrustedPeer]]:
    """Insert or update a validated TrustedPeer in `.robot-gate/trusted_peers.json`."""
    existing, errors = load_trusted_peers_file(path, base_dir=base_dir)
    if path.exists() and errors and not existing:
        raise ValueError(f"Refusing to overwrite malformed {path}: {'; '.join(errors)}")
    existing[peer.peer_id] = peer
    saved_path = save_trusted_peers_file(path, existing)
    return saved_path, existing


# --------------------------------------------------------------------------- 2. IntentProposal
@dataclass(frozen=True)
class IntentProposal:
    """Leader-signed multi-robot intent proposal (`graft.intent_proposal/0.3`).

    Leaders propose intents; followers independently authenticate, gate, and sign
    a linked `CausalReceipt`.
    """

    proposal_id: str
    leader_id: str
    leader_key_id: str
    target_robot_id: str
    action: str
    payload: dict[str, Any]
    leader_world_model_sha256: str
    nonce: str = field(default_factory=lambda: uuid.uuid4().hex)
    issued_at_utc: str = field(default_factory=current_utc_iso)
    issued_at_epoch_ms: int = field(default_factory=current_epoch_ms)
    ttl_ms: int = DEFAULT_ZONE_LEASE_TTL_MS
    expires_at_monotonic_ms: int | None = None
    schema: str = INTENT_PROPOSAL_SCHEMA
    signature_b64: str = ""

    def body_dict(self) -> dict[str, Any]:
        """Canonical signable body (strictly excludes `signature_b64`)."""
        body: dict[str, Any] = {
            "schema": self.schema,
            "proposal_id": self.proposal_id,
            "leader_id": self.leader_id,
            "leader_key_id": self.leader_key_id,
            "target_robot_id": self.target_robot_id,
            "action": self.action,
            "payload": self.payload,
            "leader_world_model_sha256": self.leader_world_model_sha256,
            "nonce": self.nonce,
            "issued_at_utc": self.issued_at_utc,
            "issued_at_epoch_ms": self.issued_at_epoch_ms,
            "ttl_ms": self.ttl_ms,
        }
        if self.expires_at_monotonic_ms is not None:
            body["expires_at_monotonic_ms"] = self.expires_at_monotonic_ms
        return body

    def to_dict(self) -> dict[str, Any]:
        d = self.body_dict()
        d["signature_b64"] = self.signature_b64
        return d

    def proposal_sha256(self) -> str:
        """SHA-256 hex digest over the RFC 8785 JCS canonical body (excluding `signature_b64`)."""
        return sha256_canonical(self.body_dict())

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> IntentProposal:
        if not isinstance(raw, dict):
            raise ValueError("IntentProposal payload must be a JSON object")
        required = (
            "proposal_id",
            "leader_id",
            "leader_key_id",
            "target_robot_id",
            "action",
            "payload",
            "leader_world_model_sha256",
            "nonce",
            "issued_at_utc",
        )
        missing = [k for k in required if k not in raw]
        if missing:
            raise ValueError(f"IntentProposal missing required field(s): {', '.join(missing)}")
        if not isinstance(raw["payload"], dict):
            raise ValueError("IntentProposal.payload must be a dict")
        exp_mono = raw.get("expires_at_monotonic_ms")
        if exp_mono is not None:
            if isinstance(exp_mono, bool):
                raise ValueError("expires_at_monotonic_ms must be an int")
            exp_mono = int(exp_mono)
        issued_epoch = raw.get("issued_at_epoch_ms", 0)
        ttl_ms = raw.get("ttl_ms", 0)
        if isinstance(issued_epoch, bool) or isinstance(ttl_ms, bool):
            raise ValueError("issued_at_epoch_ms and ttl_ms must be ints")
        return cls(
            schema=str(raw.get("schema", INTENT_PROPOSAL_SCHEMA)),
            proposal_id=str(raw["proposal_id"]),
            leader_id=str(raw["leader_id"]),
            leader_key_id=str(raw["leader_key_id"]),
            target_robot_id=str(raw["target_robot_id"]),
            action=str(raw["action"]),
            payload=dict(raw["payload"]),
            leader_world_model_sha256=str(raw["leader_world_model_sha256"]),
            nonce=str(raw["nonce"]),
            issued_at_utc=str(raw["issued_at_utc"]),
            issued_at_epoch_ms=int(issued_epoch),
            ttl_ms=int(ttl_ms),
            expires_at_monotonic_ms=exp_mono,
            signature_b64=str(raw.get("signature_b64", "")),
        )


def _proposal_body_and_sig(proposal: IntentProposal | dict[str, Any]) -> tuple[dict[str, Any], str]:
    if isinstance(proposal, IntentProposal):
        return proposal.body_dict(), proposal.signature_b64
    if isinstance(proposal, dict):
        sig = proposal.get("signature_b64", "")
        body = {k: v for k, v in proposal.items() if k != "signature_b64"}
        return body, sig if isinstance(sig, str) else ""
    raise TypeError(f"Expected IntentProposal or dict, got {type(proposal).__name__}")


def sign_proposal(
    proposal: IntentProposal,
    private_key_pem: str | bytes | Path,
) -> IntentProposal:
    """Sign an `IntentProposal` with pqc-hybrid-v1 (Ed25519 + ML-DSA-65) over RFC 8785 JCS bytes."""
    sig_b64 = _sign_body(proposal.body_dict(), private_key_pem)
    return replace(proposal, signature_b64=sig_b64)


def verify_proposal_signature(
    proposal: IntentProposal | dict[str, Any],
    public_key_pem: str | bytes | Path,
    *,
    require_pq: bool = False,
) -> tuple[bool, str]:
    """Verify an `IntentProposal`'s signature (pqc-hybrid-v1; strictly fail-closed, no downgrade)."""
    try:
        body, sig_b64 = _proposal_body_and_sig(proposal)
    except Exception as exc:
        return False, f"invalid proposal object: {exc}"
    return _verify_body(body, sig_b64, public_key_pem, require_pq=require_pq)


# --------------------------------------------------------------------------- 3. CausalReceipt & DelegationGate
@dataclass(frozen=True)
class CausalReceipt:
    """Follower-signed receipt establishing a dual-signed cross-robot chain of custody."""

    receipt_id: str
    follower_id: str
    follower_key_id: str
    parent_proposal_id: str
    parent_proposal_sha256: str
    parent_robot_id: str
    action: str
    leader_world_model_sha256: str
    follower_world_model_sha256: str
    decision: str  # "ALLOW" | "DENY"
    reason_code: str
    detail: str
    evaluated_at_utc: str = field(default_factory=current_utc_iso)
    iso_13850_safety_boundary: str = ISO_13850_INTEROP_SAFETY_BOUNDARY
    schema: str = CAUSAL_RECEIPT_SCHEMA
    follower_signature_b64: str = ""

    def body_dict(self) -> dict[str, Any]:
        """Canonical signable body (strictly excludes `follower_signature_b64`)."""
        return {
            "schema": self.schema,
            "receipt_id": self.receipt_id,
            "follower_id": self.follower_id,
            "follower_key_id": self.follower_key_id,
            "parent_proposal_id": self.parent_proposal_id,
            "parent_proposal_sha256": self.parent_proposal_sha256,
            "parent_robot_id": self.parent_robot_id,
            "action": self.action,
            "leader_world_model_sha256": self.leader_world_model_sha256,
            "follower_world_model_sha256": self.follower_world_model_sha256,
            "decision": self.decision,
            "reason_code": self.reason_code,
            "detail": self.detail,
            "evaluated_at_utc": self.evaluated_at_utc,
            "iso_13850_safety_boundary": self.iso_13850_safety_boundary,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.body_dict()
        d["follower_signature_b64"] = self.follower_signature_b64
        return d

    def receipt_sha256(self) -> str:
        return sha256_canonical(self.body_dict())

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CausalReceipt:
        if not isinstance(raw, dict):
            raise ValueError("CausalReceipt payload must be a JSON object")
        return cls(
            schema=str(raw.get("schema", CAUSAL_RECEIPT_SCHEMA)),
            receipt_id=str(raw["receipt_id"]),
            follower_id=str(raw["follower_id"]),
            follower_key_id=str(raw["follower_key_id"]),
            parent_proposal_id=str(raw["parent_proposal_id"]),
            parent_proposal_sha256=str(raw["parent_proposal_sha256"]),
            parent_robot_id=str(raw["parent_robot_id"]),
            action=str(raw["action"]),
            leader_world_model_sha256=str(raw["leader_world_model_sha256"]),
            follower_world_model_sha256=str(raw["follower_world_model_sha256"]),
            decision=str(raw["decision"]),
            reason_code=str(raw["reason_code"]),
            detail=str(raw.get("detail", "")),
            evaluated_at_utc=str(raw["evaluated_at_utc"]),
            iso_13850_safety_boundary=str(
                raw.get("iso_13850_safety_boundary", ISO_13850_INTEROP_SAFETY_BOUNDARY)
            ),
            follower_signature_b64=str(raw.get("follower_signature_b64", "")),
        )


def sign_causal_receipt(
    receipt: CausalReceipt,
    private_key_pem: str | bytes | Path,
) -> CausalReceipt:
    """Sign a `CausalReceipt` with the follower's pqc-hybrid-v1 key over RFC 8785 JCS."""
    sig_b64 = _sign_body(receipt.body_dict(), private_key_pem)
    return replace(receipt, follower_signature_b64=sig_b64)


def verify_causal_receipt_signature(
    receipt: CausalReceipt | dict[str, Any],
    public_key_pem: str | bytes | Path,
    *,
    require_pq: bool = False,
) -> tuple[bool, str]:
    """Verify a `CausalReceipt`'s follower signature (pqc-hybrid-v1; fail-closed, no downgrade)."""
    if isinstance(receipt, CausalReceipt):
        body = receipt.body_dict()
        sig_b64 = receipt.follower_signature_b64
    elif isinstance(receipt, dict):
        sig_val = receipt.get("follower_signature_b64", "")
        sig_b64 = sig_val if isinstance(sig_val, str) else ""
        body = {k: v for k, v in receipt.items() if k != "follower_signature_b64"}
    else:
        return False, f"invalid receipt object: {type(receipt).__name__}"
    return _verify_body(body, sig_b64, public_key_pem, require_pq=require_pq)


def _interpret_local_evaluator_result(result: Any) -> tuple[bool, str, str]:
    """Normalize flexible `local_evaluator(proposal)` return shapes (fail-closed)."""
    if isinstance(result, bool):
        if result:
            return True, OK_ALLOW, "follower local gate allowed proposal"
        return False, ERR_LOCAL_GATE_DENIED, "follower local gate denied proposal"
    if isinstance(result, tuple):
        if len(result) == 2:
            ok = bool(result[0])
            msg = str(result[1])
            if ok:
                return True, OK_ALLOW, msg
            code = msg if msg.startswith("ERR_") else ERR_LOCAL_GATE_DENIED
            return False, code, msg
        if len(result) >= 3:
            ok = bool(result[0])
            code = str(result[1])
            detail = str(result[2])
            if ok:
                return True, OK_ALLOW, detail
            return False, code or ERR_LOCAL_GATE_DENIED, detail
    if isinstance(result, dict):
        ok = bool(result.get("allowed", False))
        code = str(result.get("reason_code", OK_ALLOW if ok else ERR_LOCAL_GATE_DENIED))
        detail = str(result.get("detail", result.get("reason", "")))
        return ok, code, detail
    return False, ERR_LOCAL_GATE_DENIED, f"unexpected local_evaluator return type: {type(result).__name__}"


class DelegationGate:
    """Follower-side fail-closed delegation gate enforcing Zero Implicit Trust.

    Every evaluated proposal—whether ALLOWED or DENIED—produces a follower-signed
    `CausalReceipt` cryptographically linked to `parent_proposal_sha256` and appends
    a `delegation.evaluated` record to `audit_chain` when configured.
    """

    def __init__(
        self,
        follower_id: str,
        follower_key_id: str,
        follower_private_key_pem: str | bytes | Path,
        trusted_peers: dict[str, TrustedPeer] | None = None,
        local_evaluator: Callable[[IntentProposal], Any] | None = None,
        audit_chain: Path | str | list[dict[str, Any]] | Callable[..., Any] | None = None,
        *,
        follower_world_model_sha256: str = "",
        world_model_provider: Callable[[], str] | None = None,
        demoted_leaders: Iterable[str] | None = None,
        monotonic_ms_fn: Callable[[], int] | None = None,
        epoch_ms_fn: Callable[[], int] | None = None,
        max_receipt_history: int = 256,
        max_nonce_history: int = 10_000,
    ) -> None:
        self.follower_id = str(follower_id)
        self.follower_key_id = str(follower_key_id)
        self._follower_private_key = _load_signing_key(follower_private_key_pem)
        if not self._follower_private_key.is_hybrid:
            raise pqsig.LegacySigningKeyError(
                "follower key is Ed25519 only; causal receipts are signed pqc-hybrid-v1 (Ed25519 + ML-DSA-65)"
            )
        self._follower_private_key_pem = _pem_to_bytes(follower_private_key_pem).decode("utf-8")
        self._follower_public_key_pem = _public_key_text(self._follower_private_key.public)
        self.trusted_peers: dict[str, TrustedPeer] = dict(trusted_peers or {})
        self.local_evaluator = local_evaluator
        self.audit_chain = audit_chain
        self.follower_world_model_sha256 = str(follower_world_model_sha256)
        self._world_model_provider = world_model_provider
        self._monotonic_ms_fn = monotonic_ms_fn or current_monotonic_ms
        self._epoch_ms_fn = epoch_ms_fn or current_epoch_ms
        self._max_nonce_history = max(1, int(max_nonce_history))
        self._seen_nonces: set[str] = set()
        self._nonce_order: deque[str] = deque()
        self._demoted_leaders: dict[str, str] = {
            str(lid): "DEMOTED" for lid in (demoted_leaders or ())
        }
        self._recent_receipts: deque[CausalReceipt] = deque(maxlen=max(1, int(max_receipt_history)))
        self._lock = threading.RLock()

    @property
    def follower_public_key_pem(self) -> str:
        return self._follower_public_key_pem

    def register_peer(self, peer: TrustedPeer) -> None:
        with self._lock:
            self.trusted_peers[peer.peer_id] = peer

    def revoke_peer(self, peer_id: str) -> bool:
        with self._lock:
            peer = self.trusted_peers.get(peer_id)
            if peer is None:
                return False
            self.trusted_peers[peer_id] = replace(peer, revoked=True)
            return True

    def demote_leader(self, leader_id: str, reason: str = "HOLD_OR_DRIFT") -> None:
        with self._lock:
            self._demoted_leaders[str(leader_id)] = str(reason)

    def clear_leader_demotion(self, leader_id: str) -> None:
        with self._lock:
            self._demoted_leaders.pop(str(leader_id), None)

    def is_leader_demoted(self, leader_id: str) -> bool:
        with self._lock:
            return str(leader_id) in self._demoted_leaders

    def recent_receipts(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._recent_receipts)[-max(0, int(limit)) :]
            return [r.to_dict() for r in items]

    def _current_follower_world_model_sha256(self, override: str | None) -> str:
        if override is not None:
            return str(override)
        if self._world_model_provider is not None:
            try:
                return str(self._world_model_provider())
            except Exception:
                return ""
        return self.follower_world_model_sha256

    def _remember_nonce(self, nonce_key: str) -> None:
        self._seen_nonces.add(nonce_key)
        self._nonce_order.append(nonce_key)
        while len(self._nonce_order) > self._max_nonce_history:
            oldest = self._nonce_order.popleft()
            self._seen_nonces.discard(oldest)

    def _check_expiry(self, proposal: IntentProposal) -> tuple[bool, str]:
        now_mono = self._monotonic_ms_fn()
        now_epoch = self._epoch_ms_fn()

        has_monotonic = proposal.expires_at_monotonic_ms is not None
        has_epoch_ttl = proposal.issued_at_epoch_ms > 0 and proposal.ttl_ms > 0

        if proposal.ttl_ms <= 0 and not has_monotonic:
            return False, f"non-positive ttl_ms ({proposal.ttl_ms})"
        if not has_monotonic and not has_epoch_ttl:
            return False, "proposal missing valid expiry bound"

        if has_monotonic:
            assert proposal.expires_at_monotonic_ms is not None
            if now_mono > proposal.expires_at_monotonic_ms:
                overdue = now_mono - proposal.expires_at_monotonic_ms
                return False, f"proposal expired by {overdue} ms (monotonic deadline exceeded)"

        if has_epoch_ttl:
            if proposal.issued_at_epoch_ms > now_epoch + _MAX_FUTURE_CLOCK_SKEW_MS:
                return False, "proposal issued_at_epoch_ms exceeds maximum allowed future skew"
            deadline_epoch = proposal.issued_at_epoch_ms + proposal.ttl_ms
            if now_epoch > deadline_epoch:
                overdue = now_epoch - deadline_epoch
                return False, f"proposal expired by {overdue} ms (epoch TTL exceeded)"
        elif proposal.ttl_ms < 0:
            return False, f"negative ttl_ms ({proposal.ttl_ms})"

        return True, "fresh"

    def _emit_receipt(
        self,
        *,
        parent_proposal_id: str,
        parent_proposal_sha256: str,
        parent_robot_id: str,
        action: str,
        leader_world_model_sha256: str,
        follower_world_model_sha256: str,
        decision: str,
        reason_code: str,
        detail: str,
    ) -> CausalReceipt:
        unsigned = CausalReceipt(
            receipt_id=f"rcpt-{uuid.uuid4().hex[:16]}",
            follower_id=self.follower_id,
            follower_key_id=self.follower_key_id,
            parent_proposal_id=parent_proposal_id,
            parent_proposal_sha256=parent_proposal_sha256,
            parent_robot_id=parent_robot_id,
            action=action,
            leader_world_model_sha256=leader_world_model_sha256,
            follower_world_model_sha256=follower_world_model_sha256,
            decision=decision,
            reason_code=reason_code,
            detail=detail,
            evaluated_at_utc=current_utc_iso(),
            iso_13850_safety_boundary=ISO_13850_INTEROP_SAFETY_BOUNDARY,
        )
        signed = sign_causal_receipt(unsigned, self._follower_private_key_pem)
        self._recent_receipts.append(signed)
        _record_audit(
            self.audit_chain,
            event="delegation.evaluated",
            decision=signed.decision,
            details={
                "receipt_id": signed.receipt_id,
                "receipt_sha256": signed.receipt_sha256(),
                "parent_proposal_id": signed.parent_proposal_id,
                "parent_proposal_sha256": signed.parent_proposal_sha256,
                "parent_robot_id": signed.parent_robot_id,
                "follower_id": signed.follower_id,
                "action": signed.action,
                "reason_code": signed.reason_code,
                "detail": signed.detail,
                "leader_world_model_sha256": signed.leader_world_model_sha256,
                "follower_world_model_sha256": signed.follower_world_model_sha256,
            },
        )
        return signed

    def evaluate(
        self,
        proposal: IntentProposal | dict[str, Any],
        *,
        follower_world_model_sha256: str | None = None,
    ) -> CausalReceipt:
        """Evaluate a leader's `IntentProposal` and return a follower-signed `CausalReceipt`."""
        with self._lock:
            fwm_hash = self._current_follower_world_model_sha256(follower_world_model_sha256)

            if isinstance(proposal, dict):
                try:
                    raw_body = {k: v for k, v in proposal.items() if k != "signature_b64"}
                    fallback_hash = sha256_canonical(raw_body)
                except Exception:
                    fallback_hash = "0" * 64
                try:
                    parsed = IntentProposal.from_dict(proposal)
                except Exception as exc:
                    return self._emit_receipt(
                        parent_proposal_id=str(proposal.get("proposal_id", "")),
                        parent_proposal_sha256=fallback_hash,
                        parent_robot_id=str(proposal.get("leader_id", "")),
                        action=str(proposal.get("action", "")),
                        leader_world_model_sha256=str(proposal.get("leader_world_model_sha256", "")),
                        follower_world_model_sha256=fwm_hash,
                        decision="DENY",
                        reason_code=ERR_MALFORMED_PROPOSAL,
                        detail=f"malformed proposal: {exc}",
                    )
            elif isinstance(proposal, IntentProposal):
                parsed = proposal
            else:
                return self._emit_receipt(
                    parent_proposal_id="",
                    parent_proposal_sha256="0" * 64,
                    parent_robot_id="",
                    action="",
                    leader_world_model_sha256="",
                    follower_world_model_sha256=fwm_hash,
                    decision="DENY",
                    reason_code=ERR_MALFORMED_PROPOSAL,
                    detail=f"unsupported proposal type: {type(proposal).__name__}",
                )

            try:
                parent_hash = parsed.proposal_sha256()
            except Exception as exc:
                return self._emit_receipt(
                    parent_proposal_id=parsed.proposal_id,
                    parent_proposal_sha256="0" * 64,
                    parent_robot_id=parsed.leader_id,
                    action=parsed.action,
                    leader_world_model_sha256=parsed.leader_world_model_sha256,
                    follower_world_model_sha256=fwm_hash,
                    decision="DENY",
                    reason_code=ERR_MALFORMED_PROPOSAL,
                    detail=f"proposal body cannot be canonicalized: {exc}",
                )

            def _deny(code: str, detail: str) -> CausalReceipt:
                return self._emit_receipt(
                    parent_proposal_id=parsed.proposal_id,
                    parent_proposal_sha256=parent_hash,
                    parent_robot_id=parsed.leader_id,
                    action=parsed.action,
                    leader_world_model_sha256=parsed.leader_world_model_sha256,
                    follower_world_model_sha256=fwm_hash,
                    decision="DENY",
                    reason_code=code,
                    detail=detail,
                )

            # 1. Schema check
            if parsed.schema != INTENT_PROPOSAL_SCHEMA:
                return _deny(
                    ERR_MALFORMED_PROPOSAL,
                    f"unsupported schema '{parsed.schema}' (expected '{INTENT_PROPOSAL_SCHEMA}')",
                )

            # 2. Target robot binding
            if parsed.target_robot_id != self.follower_id:
                return _deny(
                    ERR_TARGET_MISMATCH,
                    f"proposal targets '{parsed.target_robot_id}', not follower '{self.follower_id}'",
                )

            # 3. Trusted peer lookup, revocation & key_id match
            peer = self.trusted_peers.get(parsed.leader_id)
            if peer is None:
                return _deny(
                    ERR_UNTRUSTED_PEER,
                    f"leader '{parsed.leader_id}' is not registered in follower trusted_peers",
                )
            if peer.revoked:
                return _deny(
                    ERR_UNTRUSTED_PEER,
                    f"leader '{parsed.leader_id}' is revoked",
                )
            if peer.key_id and parsed.leader_key_id != peer.key_id:
                return _deny(
                    ERR_UNTRUSTED_PEER,
                    f"leader_key_id '{parsed.leader_key_id}' does not match registered key_id '{peer.key_id}'",
                )

            # 4. Signature verification (pqc-hybrid-v1 or legacy Ed25519; fail-closed)
            sig_ok, sig_note = verify_proposal_signature(parsed, peer.public_key_pem)
            if not sig_ok:
                return _deny(ERR_INVALID_SIGNATURE, sig_note)

            # 5. Replay protection via seen nonces
            if not parsed.nonce or not parsed.nonce.strip():
                return _deny(ERR_REPLAY_NONCE, "proposal missing non-empty nonce")
            nonce_key = f"{parsed.leader_id}:{parsed.nonce}"
            if nonce_key in self._seen_nonces:
                return _deny(
                    ERR_REPLAY_NONCE,
                    f"replay detected: nonce '{parsed.nonce}' already consumed for leader '{parsed.leader_id}'",
                )
            self._remember_nonce(nonce_key)

            # 6. Expiry check (monotonic and/or epoch TTL)
            fresh, exp_note = self._check_expiry(parsed)
            if not fresh:
                return _deny(ERR_PROPOSAL_EXPIRED, exp_note)

            # 7. Leader demotion / hold check
            if parsed.leader_id in self._demoted_leaders:
                demote_reason = self._demoted_leaders[parsed.leader_id]
                return _deny(
                    ERR_LEADER_DEMOTED,
                    f"leader '{parsed.leader_id}' is demoted/held ({demote_reason})",
                )

            # 8. Action allowlist scope check
            if parsed.action not in peer.allowed_actions:
                return _deny(
                    ERR_SCOPE_DENIED,
                    f"action '{parsed.action}' not permitted for leader '{parsed.leader_id}'",
                )

            # 9. Follower's own local gate / bounds evaluator
            if self.local_evaluator is not None:
                try:
                    raw_res = self.local_evaluator(parsed)
                except Exception as exc:
                    return _deny(
                        ERR_LOCAL_GATE_DENIED,
                        f"follower local_evaluator raised exception (fail-closed): {exc}",
                    )
                local_ok, local_code, local_detail = _interpret_local_evaluator_result(raw_res)
                if not local_ok:
                    return _deny(local_code, local_detail)
                allow_detail = local_detail or "verified leader proposal and follower local gate"
            else:
                allow_detail = "verified leader proposal (peer, signature, nonce, TTL, scope)"

            return self._emit_receipt(
                parent_proposal_id=parsed.proposal_id,
                parent_proposal_sha256=parent_hash,
                parent_robot_id=parsed.leader_id,
                action=parsed.action,
                leader_world_model_sha256=parsed.leader_world_model_sha256,
                follower_world_model_sha256=fwm_hash,
                decision="ALLOW",
                reason_code=OK_ALLOW,
                detail=allow_detail,
            )

    def status_snapshot(self, *, recent_limit: int = 20) -> dict[str, Any]:
        with self._lock:
            active_peers = [p for p in self.trusted_peers.values() if not p.revoked]
            revoked_peers = [p for p in self.trusted_peers.values() if p.revoked]
            return {
                "follower_id": self.follower_id,
                "follower_key_id": self.follower_key_id,
                "trusted_peers_count": len(self.trusted_peers),
                "active_peers_count": len(active_peers),
                "revoked_peers_count": len(revoked_peers),
                "trusted_peers": [p.to_dict() for p in self.trusted_peers.values()],
                "demoted_leaders": dict(self._demoted_leaders),
                "seen_nonces_count": len(self._seen_nonces),
                "recent_receipts": self.recent_receipts(limit=recent_limit),
                "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
            }


# --------------------------------------------------------------------------- 4. Offline Causal Chain Verifier
def _lookup_peer_public_key(
    peer_public_keys: dict[str, str],
    robot_id: str,
    key_id: str = "",
) -> str | None:
    if key_id and f"{robot_id}:{key_id}" in peer_public_keys:
        return peer_public_keys[f"{robot_id}:{key_id}"]
    if robot_id in peer_public_keys:
        return peer_public_keys[robot_id]
    if key_id and key_id in peer_public_keys:
        return peer_public_keys[key_id]
    return None


def verify_causal_chain(
    leader_proposals: list[dict[str, Any] | IntentProposal],
    follower_receipts: list[dict[str, Any] | CausalReceipt],
    peer_public_keys: dict[str, str],
    *,
    require_pq: bool = False,
) -> dict[str, Any]:
    """Offline verifier reconstructing and validating cross-robot dual-signed custody.

    Verifies for every link:
      - Parent `IntentProposal` canonical SHA-256 matches `receipt.parent_proposal_sha256`
      - Leader signature on `IntentProposal` verifies (pqc-hybrid-v1; legacy Ed25519 is classical only)
      - Follower signature on `CausalReceipt` verifies (same policy; `require_pq` rejects legacy)
      - Metadata consistency (`parent_robot_id`, `parent_proposal_id`, `action`,
        `leader_world_model_sha256`) matches between leader proposal and follower receipt
    """
    errors: list[str] = []
    verified_links: list[dict[str, Any]] = []

    proposals_by_hash: dict[str, tuple[dict[str, Any], bool, str]] = {}
    proposal_dicts: list[dict[str, Any]] = []
    for idx, item in enumerate(leader_proposals):
        pdict = item.to_dict() if isinstance(item, IntentProposal) else item
        if not isinstance(pdict, dict):
            errors.append(f"proposal[{idx}]: expected dict or IntentProposal")
            continue
        proposal_dicts.append(pdict)
        body = {k: v for k, v in pdict.items() if k != "signature_b64"}
        try:
            phash = sha256_canonical(body)
        except Exception as exc:
            errors.append(f"proposal[{idx}]: canonicalization failed: {exc}")
            continue
        leader_id = str(pdict.get("leader_id", ""))
        leader_key_id = str(pdict.get("leader_key_id", ""))
        leader_pub = _lookup_peer_public_key(peer_public_keys, leader_id, leader_key_id)
        if not leader_pub:
            sig_ok, sig_note = False, f"missing public key for leader '{leader_id}'"
            errors.append(f"proposal[{idx}] ({pdict.get('proposal_id', phash[:12])}): {sig_note}")
        else:
            sig_ok, sig_note = verify_proposal_signature(pdict, leader_pub, require_pq=require_pq)
            if not sig_ok:
                errors.append(
                    f"proposal[{idx}] ({pdict.get('proposal_id', phash[:12])}): leader signature invalid: {sig_note}"
                )
        proposals_by_hash[phash] = (pdict, sig_ok, sig_note)

    receipt_dicts: list[dict[str, Any]] = []
    for idx, item in enumerate(follower_receipts):
        rdict = item.to_dict() if isinstance(item, CausalReceipt) else item
        if not isinstance(rdict, dict):
            errors.append(f"receipt[{idx}]: expected dict or CausalReceipt")
            continue
        receipt_dicts.append(rdict)

        receipt_id = str(rdict.get("receipt_id", f"idx-{idx}"))
        follower_id = str(rdict.get("follower_id", ""))
        follower_key_id = str(rdict.get("follower_key_id", ""))
        parent_hash = str(rdict.get("parent_proposal_sha256", ""))
        parent_robot_id = str(rdict.get("parent_robot_id", ""))

        # Verify follower signature on CausalReceipt
        follower_pub = _lookup_peer_public_key(peer_public_keys, follower_id, follower_key_id)
        if not follower_pub:
            f_ok, f_note = False, f"missing public key for follower '{follower_id}'"
        else:
            f_ok, f_note = verify_causal_receipt_signature(rdict, follower_pub, require_pq=require_pq)
        if not f_ok:
            errors.append(f"receipt[{idx}] ({receipt_id}): follower signature invalid: {f_note}")

        # Verify parent proposal link
        parent_entry = proposals_by_hash.get(parent_hash)
        if parent_entry is None:
            errors.append(
                f"receipt[{idx}] ({receipt_id}): parent_proposal_sha256 '{parent_hash[:16]}...' not found in leader_proposals"
            )
            continue

        parent_dict, l_ok, l_note = parent_entry
        link_errors: list[str] = []
        if str(parent_dict.get("leader_id", "")) != parent_robot_id:
            link_errors.append(
                f"parent_robot_id mismatch (proposal '{parent_dict.get('leader_id')}' != receipt '{parent_robot_id}')"
            )
        if "parent_proposal_id" in rdict and str(parent_dict.get("proposal_id", "")) != str(
            rdict.get("parent_proposal_id", "")
        ):
            link_errors.append("parent_proposal_id mismatch between proposal and receipt")
        if str(parent_dict.get("leader_world_model_sha256", "")) != str(
            rdict.get("leader_world_model_sha256", "")
        ):
            link_errors.append("leader_world_model_sha256 mismatch between proposal and receipt")
        if "action" in rdict and str(parent_dict.get("action", "")) != str(rdict.get("action", "")):
            link_errors.append("action mismatch between proposal and receipt")

        for le in link_errors:
            errors.append(f"receipt[{idx}] ({receipt_id}): {le}")

        if f_ok and l_ok and not link_errors:
            verified_links.append(
                {
                    "receipt_id": receipt_id,
                    "parent_proposal_id": parent_dict.get("proposal_id"),
                    "parent_proposal_sha256": parent_hash,
                    "parent_robot_id": parent_robot_id,
                    "follower_id": follower_id,
                    "action": rdict.get("action", parent_dict.get("action")),
                    "decision": rdict.get("decision"),
                    "reason_code": rdict.get("reason_code"),
                    "leader_world_model_sha256": rdict.get("leader_world_model_sha256"),
                    "follower_world_model_sha256": rdict.get("follower_world_model_sha256"),
                    "leader_signature_valid": True,
                    "follower_signature_valid": True,
                    "causal_link_valid": True,
                }
            )

    return {
        "valid": len(errors) == 0 and len(verified_links) == len(receipt_dicts),
        "proposals_checked": len(proposal_dicts),
        "receipts_checked": len(receipt_dicts),
        "verified_links": verified_links,
        "errors": errors,
        "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
    }


# --------------------------------------------------------------------------- 5. ZoneLease & ZoneLeaseManager
def _clamp_ttl_ms(ttl_ms: int) -> int:
    if isinstance(ttl_ms, bool):
        raise ValueError("ttl_ms must be an integer")
    val = int(ttl_ms)
    if val < MIN_ZONE_LEASE_TTL_MS:
        return MIN_ZONE_LEASE_TTL_MS
    if val > MAX_ZONE_LEASE_TTL_MS:
        return MAX_ZONE_LEASE_TTL_MS
    return val


@dataclass(frozen=True)
class ZoneLease:
    """Monotonic-clock time-bounded exclusive lease over a named shared spatial zone."""

    lease_id: str
    zone_id: str
    holder_robot_id: str
    ttl_ms: int
    acquired_monotonic_s: float
    expires_monotonic_s: float
    acquired_at_utc: str = field(default_factory=current_utc_iso)
    renew_count: int = 0
    revoked: bool = False
    revocation_reason: str | None = None
    boot_id: str | None = None

    def is_active(self, now_monotonic_s: float | None = None) -> bool:
        if self.revoked:
            return False
        now = time.monotonic() if now_monotonic_s is None else float(now_monotonic_s)
        return now < self.expires_monotonic_s

    def remaining_ms(self, now_monotonic_s: float | None = None) -> int:
        if self.revoked:
            return 0
        now = time.monotonic() if now_monotonic_s is None else float(now_monotonic_s)
        rem = self.expires_monotonic_s - now
        if rem <= 0.0:
            return 0
        return int(round(rem * 1000.0))

    def to_dict(self, now_monotonic_s: float | None = None) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "zone_id": self.zone_id,
            "holder_robot_id": self.holder_robot_id,
            "ttl_ms": self.ttl_ms,
            "acquired_at_utc": self.acquired_at_utc,
            "remaining_ms": self.remaining_ms(now_monotonic_s=now_monotonic_s),
            "active": self.is_active(now_monotonic_s=now_monotonic_s),
            "renew_count": self.renew_count,
            "revoked": self.revoked,
            "revocation_reason": self.revocation_reason,
            "boot_id": self.boot_id,
        }


@dataclass(frozen=True)
class ZoneLeaseResult:
    """Result envelope for `ZoneLeaseManager.{acquire, renew, release}`."""

    ok: bool
    reason_code: str
    detail: str
    lease: ZoneLease | None = None

    def to_dict(self, now_monotonic_s: float | None = None) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reason_code": self.reason_code,
            "detail": self.detail,
            "lease": self.lease.to_dict(now_monotonic_s=now_monotonic_s)
            if self.lease is not None
            else None,
        }


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write a JSON document using temp-file + fsync + os.replace (mode 0600)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{secrets.token_hex(6)}")
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


class ZoneLeaseManager:
    """Time-bounded shared-space mutual exclusion manager (monotonic clock, fail-closed).

    Every shared zone defaults to hard Keep-Out (`is_zone_keepout_for() -> True`)
    unless the querying robot holds a valid, non-expired, non-revoked lease.
    TTLs are strictly clamped to `[500, 5000] ms` using `time.monotonic()`,
    making lease expiry immune to NTP wall-clock jumps.

    When `journal_path` is provided, every state change is atomically persisted to disk
    together with a per-daemon `boot_id` nonce. On reload/restart, prior leases are NEVER
    resumed: every prior lease is explicitly revoked to `KEEP_OUT` (`DAEMON_RESTART_KEEP_OUT`)
    and audited (`restart is never resume` invariant; 0 PL/SIL software credit).
    """

    def __init__(
        self,
        zones: Iterable[str] | None = None,
        *,
        strict_declared_zones: bool = False,
        monotonic_fn: Callable[[], float] | None = None,
        audit_chain: Path | str | list[dict[str, Any]] | Callable[..., Any] | None = None,
        journal_path: Path | str | None = None,
        boot_id: str | None = None,
    ) -> None:
        self._monotonic_fn = monotonic_fn or time.monotonic
        self._strict_declared_zones = bool(strict_declared_zones)
        self._audit_chain = audit_chain
        self._journal_path: Path | None = Path(journal_path) if journal_path is not None else None
        clean_boot = str(boot_id).strip() if isinstance(boot_id, str) and boot_id.strip() else ""
        self._boot_id: str = clean_boot or f"boot-{uuid.uuid4().hex[:16]}"
        self._zone_metadata: dict[str, dict[str, Any]] = {}
        self._leases: dict[str, ZoneLease] = {}
        self._restart_revoked_leases: list[ZoneLease] = []
        self._prior_boot_id: str | None = None
        self._lock = threading.RLock()
        if self._journal_path is not None:
            self._load_journal_fail_closed_locked()
        for z in zones or ():
            self.declare_zone(str(z))

    @property
    def boot_id(self) -> str:
        return self._boot_id

    @property
    def journal_path(self) -> Path | None:
        return self._journal_path

    @property
    def prior_boot_id(self) -> str | None:
        return self._prior_boot_id

    @property
    def restart_revoked_leases(self) -> tuple[ZoneLease, ...]:
        with self._lock:
            return tuple(self._restart_revoked_leases)

    def _serialize_journal_locked(self) -> dict[str, Any]:
        leases_doc: dict[str, dict[str, Any]] = {}
        for zid in sorted(self._leases.keys()):
            lease = self._leases[zid]
            leases_doc[zid] = {
                "lease_id": lease.lease_id,
                "zone_id": lease.zone_id,
                "holder_robot_id": lease.holder_robot_id,
                "ttl_ms": lease.ttl_ms,
                "acquired_at_utc": lease.acquired_at_utc,
                "renew_count": lease.renew_count,
                "revoked": lease.revoked,
                "revocation_reason": lease.revocation_reason,
                "boot_id": lease.boot_id or self._boot_id,
            }
        body: dict[str, Any] = {
            "schema": ZONE_LEASE_JOURNAL_SCHEMA,
            "boot_id": self._boot_id,
            "updated_at_utc": current_utc_iso(),
            "clock": "monotonic",
            "fail_closed_default": "KEEP_OUT",
            "restart_is_never_resume": True,
            "software_pl_sil_credit": 0,
            "zones": {k: dict(v) for k, v in sorted(self._zone_metadata.items())},
            "leases": leases_doc,
        }
        body["journal_sha256"] = sha256_canonical(body)
        return body

    def _persist_journal_locked(self) -> None:
        if self._journal_path is None:
            return
        _atomic_write_json(self._journal_path, self._serialize_journal_locked())

    def _load_journal_fail_closed_locked(self) -> None:
        """Load any prior ZoneLease journal on boot, NEVER resuming prior leases.

        Every prior lease from a previous daemon boot (or journal reload) is marked
        expired and revoked to KEEP_OUT, recorded in the audit log, and persisted under
        this daemon's fresh boot_id. Corrupt or tampered journals fail closed to KEEP_OUT.
        """
        jp = self._journal_path
        if jp is None or not jp.exists():
            return
        now = float(self._monotonic_fn())
        try:
            raw = json.loads(jp.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("journal root must be a JSON object")
        except Exception as exc:  # noqa: BLE001 - fail closed on corrupt journal
            _record_audit(
                self._audit_chain,
                event="zone_lease.journal.corrupt",
                decision="DENY",
                details={
                    "boot_id": self._boot_id,
                    "reason": f"corrupt zone lease journal; all zones fail closed to KEEP_OUT ({exc})",
                    "fail_closed_default": "KEEP_OUT",
                    "software_pl_sil_credit": 0,
                },
            )
            self._persist_journal_locked()
            return

        recorded_sha = raw.get("journal_sha256")
        body_no_sha = {k: v for k, v in raw.items() if k != "journal_sha256"}
        digest_valid = isinstance(recorded_sha, str) and recorded_sha == sha256_canonical(body_no_sha)
        if not digest_valid:
            _record_audit(
                self._audit_chain,
                event="zone_lease.journal.tampered",
                decision="DENY",
                details={
                    "boot_id": self._boot_id,
                    "reason": "zone lease journal digest mismatch; failing closed to KEEP_OUT",
                    "fail_closed_default": "KEEP_OUT",
                    "software_pl_sil_credit": 0,
                },
            )

        prior_boot = str(raw.get("boot_id") or "unknown").strip() or "unknown"
        self._prior_boot_id = prior_boot

        raw_zones = raw.get("zones")
        if isinstance(raw_zones, dict):
            for zid, meta in raw_zones.items():
                clean_zid = str(zid).strip()
                if clean_zid:
                    self._zone_metadata[clean_zid] = dict(meta) if isinstance(meta, dict) else {}

        revoked_count = 0
        raw_leases = raw.get("leases")
        if isinstance(raw_leases, dict):
            for zid, entry in raw_leases.items():
                if not isinstance(entry, dict):
                    continue
                clean_zid = str(entry.get("zone_id") or zid).strip()
                if not clean_zid:
                    continue
                if clean_zid not in self._zone_metadata:
                    self._zone_metadata[clean_zid] = {}
                lease_id = str(entry.get("lease_id") or f"prior-{uuid.uuid4().hex[:8]}").strip()
                holder = str(entry.get("holder_robot_id") or "unknown").strip() or "unknown"
                ttl_ms = _clamp_ttl_ms(entry.get("ttl_ms", DEFAULT_ZONE_LEASE_TTL_MS))
                acquired_utc = str(entry.get("acquired_at_utc") or current_utc_iso())
                renew_count = max(0, int(entry.get("renew_count") or 0))
                lease_boot = str(entry.get("boot_id") or prior_boot).strip() or prior_boot
                was_revoked = bool(entry.get("revoked", False))
                prior_reason = entry.get("revocation_reason")

                if was_revoked:
                    rev_reason = str(prior_reason or ERR_ZONE_LEASE_DAEMON_RESTART)
                else:
                    if lease_boot != self._boot_id:
                        rev_reason = f"{ERR_ZONE_LEASE_DAEMON_RESTART}:prior_boot={lease_boot}"
                    else:
                        rev_reason = f"{ERR_ZONE_LEASE_DAEMON_RESTART}:reload_never_resumes"

                revoked_lease = ZoneLease(
                    lease_id=lease_id,
                    zone_id=clean_zid,
                    holder_robot_id=holder,
                    ttl_ms=ttl_ms,
                    acquired_monotonic_s=now - 1.0,
                    expires_monotonic_s=now - 1.0,
                    acquired_at_utc=acquired_utc,
                    renew_count=renew_count,
                    revoked=True,
                    revocation_reason=rev_reason,
                    boot_id=lease_boot,
                )
                self._leases[clean_zid] = revoked_lease
                if not was_revoked:
                    revoked_count += 1
                    self._restart_revoked_leases.append(revoked_lease)
                    _record_audit(
                        self._audit_chain,
                        event="zone_lease.restart_revoke",
                        decision="REVOKE",
                        details={
                            "zone_id": clean_zid,
                            "lease_id": lease_id,
                            "holder_robot_id": holder,
                            "prior_boot_id": lease_boot,
                            "boot_id": self._boot_id,
                            "reason": rev_reason,
                            "fail_closed_default": "KEEP_OUT",
                            "restart_is_never_resume": True,
                            "software_pl_sil_credit": 0,
                        },
                    )

        _record_audit(
            self._audit_chain,
            event="zone_lease.journal.reload",
            decision="REVOKE" if revoked_count > 0 else "ALLOW",
            details={
                "prior_boot_id": prior_boot,
                "boot_id": self._boot_id,
                "revoked_prior_leases": revoked_count,
                "declared_zones": len(self._zone_metadata),
                "digest_valid": digest_valid,
                "fail_closed_default": "KEEP_OUT",
                "restart_is_never_resume": True,
                "software_pl_sil_credit": 0,
            },
        )
        self._persist_journal_locked()

    def declare_zone(self, zone_id: str, metadata: dict[str, Any] | None = None) -> None:
        zid = str(zone_id).strip()
        if not zid:
            raise ValueError("zone_id must be non-empty")
        with self._lock:
            self._zone_metadata[zid] = dict(metadata or {})
            self._persist_journal_locked()

    def _active_lease_locked(self, zone_id: str, now: float) -> ZoneLease | None:
        lease = self._leases.get(zone_id)
        if lease is None:
            return None
        if not lease.is_active(now):
            return None
        return lease

    def acquire(
        self,
        zone_id: str,
        holder_robot_id: str,
        ttl_ms: int = DEFAULT_ZONE_LEASE_TTL_MS,
    ) -> ZoneLeaseResult:
        """Grant a mutually exclusive lease ONLY if zone is unheld or prior lease expired."""
        zid = str(zone_id).strip()
        holder = str(holder_robot_id).strip()
        if not zid or not holder:
            return ZoneLeaseResult(
                ok=False,
                reason_code=ERR_ZONE_LEASE_UNAUTHORIZED,
                detail="zone_id and holder_robot_id must be non-empty",
            )
        clamped_ttl = _clamp_ttl_ms(ttl_ms)
        with self._lock:
            if zid not in self._zone_metadata:
                if self._strict_declared_zones:
                    return ZoneLeaseResult(
                        ok=False,
                        reason_code=ERR_ZONE_UNDECLARED,
                        detail=f"zone '{zid}' is not declared",
                    )
                self._zone_metadata[zid] = {}

            now = float(self._monotonic_fn())
            existing = self._active_lease_locked(zid, now)
            if existing is not None:
                _record_audit(
                    self._audit_chain,
                    event="zone_lease.acquire",
                    decision="DENY",
                    details={
                        "zone_id": zid,
                        "requester": holder,
                        "current_holder": existing.holder_robot_id,
                        "reason_code": ERR_ZONE_LEASE_CONFLICT,
                    },
                )
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_CONFLICT,
                    detail=(
                        f"zone '{zid}' is currently leased by '{existing.holder_robot_id}' "
                        f"({existing.remaining_ms(now)} ms remaining)"
                    ),
                    lease=None,
                )

            lease = ZoneLease(
                lease_id=f"lease-{uuid.uuid4().hex[:12]}",
                zone_id=zid,
                holder_robot_id=holder,
                ttl_ms=clamped_ttl,
                acquired_monotonic_s=now,
                expires_monotonic_s=now + (clamped_ttl / 1000.0),
                acquired_at_utc=current_utc_iso(),
                boot_id=self._boot_id,
            )
            self._leases[zid] = lease
            self._persist_journal_locked()
            _record_audit(
                self._audit_chain,
                event="zone_lease.acquire",
                decision="ALLOW",
                details={
                    "zone_id": zid,
                    "lease_id": lease.lease_id,
                    "holder_robot_id": holder,
                    "ttl_ms": clamped_ttl,
                    "boot_id": self._boot_id,
                },
            )
            return ZoneLeaseResult(
                ok=True,
                reason_code=OK_ALLOW,
                detail=f"lease '{lease.lease_id}' granted on '{zid}' for {clamped_ttl} ms",
                lease=lease,
            )

    def renew(
        self,
        zone_id: str,
        lease_id: str,
        holder_robot_id: str,
        ttl_ms: int = DEFAULT_ZONE_LEASE_TTL_MS,
    ) -> ZoneLeaseResult:
        """Renew an active lease held by `holder_robot_id` before expiry."""
        zid = str(zone_id).strip()
        lid = str(lease_id).strip()
        holder = str(holder_robot_id).strip()
        clamped_ttl = _clamp_ttl_ms(ttl_ms)
        with self._lock:
            current = self._leases.get(zid)
            if current is None:
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_NOT_FOUND,
                    detail=f"no lease found for zone '{zid}'",
                )
            if current.lease_id != lid or current.holder_robot_id != holder:
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_UNAUTHORIZED,
                    detail=f"lease '{lid}' / holder '{holder}' does not match active lease on '{zid}'",
                )
            if current.revoked:
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_REVOKED,
                    detail=f"lease '{lid}' on '{zid}' was revoked ({current.revocation_reason})",
                )
            now = float(self._monotonic_fn())
            if not current.is_active(now):
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_EXPIRED,
                    detail=f"lease '{lid}' on '{zid}' expired; must re-acquire",
                )
            renewed = replace(
                current,
                ttl_ms=clamped_ttl,
                expires_monotonic_s=now + (clamped_ttl / 1000.0),
                renew_count=current.renew_count + 1,
            )
            self._leases[zid] = renewed
            self._persist_journal_locked()
            _record_audit(
                self._audit_chain,
                event="zone_lease.renew",
                decision="ALLOW",
                details={
                    "zone_id": zid,
                    "lease_id": renewed.lease_id,
                    "holder_robot_id": holder,
                    "ttl_ms": clamped_ttl,
                    "renew_count": renewed.renew_count,
                },
            )
            return ZoneLeaseResult(
                ok=True,
                reason_code=OK_ALLOW,
                detail=f"lease '{renewed.lease_id}' renewed on '{zid}' for {clamped_ttl} ms",
                lease=renewed,
            )

    def release(
        self,
        zone_id: str,
        lease_id: str,
        holder_robot_id: str,
    ) -> ZoneLeaseResult:
        """Explicitly release a lease, immediately restoring hard Keep-Out for the holder."""
        zid = str(zone_id).strip()
        lid = str(lease_id).strip()
        holder = str(holder_robot_id).strip()
        with self._lock:
            current = self._leases.get(zid)
            if current is None:
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_NOT_FOUND,
                    detail=f"no lease found for zone '{zid}'",
                )
            if current.lease_id != lid or current.holder_robot_id != holder:
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_UNAUTHORIZED,
                    detail=f"lease '{lid}' / holder '{holder}' does not own zone '{zid}'",
                )
            if current.revoked:
                return ZoneLeaseResult(
                    ok=False,
                    reason_code=ERR_ZONE_LEASE_REVOKED,
                    detail=f"lease '{lid}' on '{zid}' is already released/revoked ({current.revocation_reason})",
                )
            released = replace(current, revoked=True, revocation_reason="RELEASED")
            self._leases[zid] = released
            self._persist_journal_locked()
            _record_audit(
                self._audit_chain,
                event="zone_lease.release",
                decision="ALLOW",
                details={
                    "zone_id": zid,
                    "lease_id": lid,
                    "holder_robot_id": holder,
                },
            )
            return ZoneLeaseResult(
                ok=True,
                reason_code=OK_ALLOW,
                detail=f"lease '{lid}' released on '{zid}'",
                lease=released,
            )

    def revoke_holder(
        self,
        holder_robot_id: str,
        reason: str = "HOLD_OR_DRIFT",
    ) -> list[ZoneLease]:
        """Immediately revoke all leases held by `holder_robot_id` (e.g. on HOLD/drift/E-stop)."""
        holder = str(holder_robot_id).strip()
        revoked_leases: list[ZoneLease] = []
        with self._lock:
            now = float(self._monotonic_fn())
            for zid, lease in list(self._leases.items()):
                if lease.holder_robot_id == holder and lease.is_active(now):
                    rev = replace(lease, revoked=True, revocation_reason=str(reason))
                    self._leases[zid] = rev
                    revoked_leases.append(rev)
                    _record_audit(
                        self._audit_chain,
                        event="zone_lease.revoke_holder",
                        decision="REVOKE",
                        details={
                            "zone_id": zid,
                            "lease_id": rev.lease_id,
                            "holder_robot_id": holder,
                            "reason": str(reason),
                        },
                    )
            if revoked_leases:
                self._persist_journal_locked()
        return revoked_leases

    def is_zone_keepout_for(self, zone_id: str, robot_id: str) -> bool:
        """FAIL-CLOSED spatial check: returns True (hard Keep-Out) unless `robot_id`
        currently holds a valid, non-expired, non-revoked lease on `zone_id`."""
        zid = str(zone_id).strip()
        rid = str(robot_id).strip()
        if not zid or not rid:
            return True
        with self._lock:
            now = float(self._monotonic_fn())
            active = self._active_lease_locked(zid, now)
            if active is None:
                return True
            return active.holder_robot_id != rid

    def snapshot(self) -> dict[str, Any]:
        """Clean JSON-serializable summary of all zones and active leases for `/v1/interop/status`."""
        with self._lock:
            now = float(self._monotonic_fn())
            all_zone_ids = sorted(set(self._zone_metadata.keys()) | set(self._leases.keys()))
            zones_out: dict[str, dict[str, Any]] = {}
            active_count = 0
            for zid in all_zone_ids:
                active = self._active_lease_locked(zid, now)
                if active is not None:
                    active_count += 1
                    zones_out[zid] = {
                        "zone_id": zid,
                        "status": "HELD",
                        "holder_robot_id": active.holder_robot_id,
                        "lease_id": active.lease_id,
                        "ttl_ms": active.ttl_ms,
                        "remaining_ms": active.remaining_ms(now),
                        "renew_count": active.renew_count,
                        "acquired_at_utc": active.acquired_at_utc,
                        "metadata": dict(self._zone_metadata.get(zid, {})),
                    }
                else:
                    last_lease = self._leases.get(zid)
                    zones_out[zid] = {
                        "zone_id": zid,
                        "status": "FREE_KEEPOUT",
                        "holder_robot_id": None,
                        "lease_id": None,
                        "ttl_ms": None,
                        "remaining_ms": 0,
                        "renew_count": 0,
                        "last_revocation_reason": (
                            last_lease.revocation_reason
                            if (last_lease is not None and last_lease.revoked)
                            else None
                        ),
                        "metadata": dict(self._zone_metadata.get(zid, {})),
                    }
            return {
                "schema": ZONE_LEASE_SNAPSHOT_SCHEMA,
                "boot_id": self._boot_id,
                "prior_boot_id": self._prior_boot_id,
                "journal_persisted": self._journal_path is not None,
                "restart_revoked_count": len(self._restart_revoked_leases),
                "restart_is_never_resume": True,
                "clock": "monotonic",
                "fail_closed_default": "KEEP_OUT",
                "ttl_bounds_ms": {
                    "min": MIN_ZONE_LEASE_TTL_MS,
                    "max": MAX_ZONE_LEASE_TTL_MS,
                },
                "declared_zone_count": len(all_zone_ids),
                "active_lease_count": active_count,
                "zones": zones_out,
                "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
            }


__all__ = [
    "CAUSAL_RECEIPT_SCHEMA",
    "DEFAULT_TRUSTED_PEER_ACTIONS",
    "DEFAULT_ZONE_LEASE_TTL_MS",
    "ERR_INVALID_SIGNATURE",
    "ERR_LEADER_DEMOTED",
    "ERR_LOCAL_GATE_DENIED",
    "ERR_MALFORMED_PROPOSAL",
    "ERR_PROPOSAL_EXPIRED",
    "ERR_REPLAY_NONCE",
    "ERR_SCOPE_DENIED",
    "ERR_TARGET_MISMATCH",
    "ERR_UNTRUSTED_PEER",
    "ERR_ZONE_LEASE_CONFLICT",
    "ERR_ZONE_LEASE_DAEMON_RESTART",
    "ERR_ZONE_LEASE_EXPIRED",
    "ERR_ZONE_LEASE_NOT_FOUND",
    "ERR_ZONE_LEASE_REVOKED",
    "ERR_ZONE_LEASE_UNAUTHORIZED",
    "ERR_ZONE_UNDECLARED",
    "INTENT_PROPOSAL_SCHEMA",
    "ISO_13850_INTEROP_SAFETY_BOUNDARY",
    "MAX_ZONE_LEASE_TTL_MS",
    "MIN_ZONE_LEASE_TTL_MS",
    "OK_ALLOW",
    "TRUSTED_PEERS_FILENAME",
    "TRUSTED_PEERS_SCHEMA",
    "VALID_PEER_ROLES",
    "ZONE_LEASE_JOURNAL_FILENAME",
    "ZONE_LEASE_JOURNAL_SCHEMA",
    "ZONE_LEASE_SNAPSHOT_SCHEMA",
    "CausalReceipt",
    "DelegationGate",
    "IntentProposal",
    "TrustedPeer",
    "ZoneLease",
    "ZoneLeaseManager",
    "ZoneLeaseResult",
    "current_epoch_ms",
    "current_monotonic_ms",
    "current_utc_iso",
    "generate_ed25519_keypair_pem",
    "generate_signing_keypair_text",
    "load_trusted_peers_file",
    "load_trusted_peers_from_entries",
    "load_trusted_peers_from_manifest_data",
    "parse_trusted_peer",
    "save_trusted_peers_file",
    "sign_causal_receipt",
    "sign_proposal",
    "upsert_trusted_peer_file",
    "verify_causal_chain",
    "verify_causal_receipt_signature",
    "verify_proposal_signature",
]
