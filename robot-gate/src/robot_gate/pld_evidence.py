"""Product Liability Directive (EU) 2024/2853 Incident Evidence Exporter & Offline Verifier.

Exports a self-contained, RFC 8785 hash-chained incident evidence bundle (`pld_evidence_bundle.json`)
for a specified UTC time window (`--since` / `--until`), supporting Article 9(4) trade-secret
redaction while preserving cryptographic hash verification and unbroken `prev_sha256` linkage.

Schema is byte-for-byte compatible with Rust `graft-verify pld-bundle` (and WASM op 12).

Guardrails (CHARTER.md):
  - Entity: Craig Merry, sole proprietor, Carmichael, California. Product: Graft Robotics.
  - States cryptographic facts only; not legal advice; software claims 0 PL/SIL credit.
  - Plain writing: zero em-dashes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT, pqsig
from .bounded_bridge import canonical_json_bytes, public_pem_to_jwk
from .changes import GENESIS, list_records
from .gate import GateConfig, _resolve_signing_key_path

PLD_SCHEMA_VERSION = "0.1-draft"
PLD_DEFAULT_REASON = "trade_secret_art_9_4"

PLD_STATEMENT = (
    "This incident evidence bundle provides RFC 8785 hash-chained records and structured "
    "Directive (EU) 2024/2853 Article 9(4) trade-secret redaction tombstones. It states "
    "cryptographic facts only, is not legal advice, and claims 0 PL/SIL credit."
)

DEFAULT_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "prompt",
        "prompt_text",
        "system_prompt",
        "user_prompt",
        "secret",
        "api_key",
        "token",
        "password",
        "proprietary_params",
        "ip_payload",
        "raw_prompt",
        "trade_secret",
        "model_weights_uri",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _sha256_value(value: Any) -> str:
    if isinstance(value, str):
        return hashlib.sha256(value.encode("utf-8")).hexdigest()
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def _redact_obj(
    obj: Any,
    sensitive_keys: frozenset[str],
    reason: str,
) -> tuple[Any, int]:
    """Recursively replace sensitive keys with Art. 9(4) redaction tombstones."""
    if isinstance(obj, dict):
        if obj.get("redacted") is True and isinstance(obj.get("sha256"), str):
            return dict(obj), 0
        out: dict[str, Any] = {}
        count = 0
        for k, v in obj.items():
            if str(k).lower() in sensitive_keys and v is not None:
                out[k] = {
                    "redacted": True,
                    "sha256": _sha256_value(v),
                    "reason": reason,
                }
                count += 1
            else:
                red_v, sub_c = _redact_obj(v, sensitive_keys, reason)
                out[k] = red_v
                count += sub_c
        return out, count
    if isinstance(obj, list):
        out_list = []
        count = 0
        for item in obj:
            red_i, sub_c = _redact_obj(item, sensitive_keys, reason)
            out_list.append(red_i)
            count += sub_c
        return out_list, count
    return obj, 0


def _sign_object(body_without_sig: dict[str, Any], priv_key_path: Path | None, kid: str) -> list[dict[str, str]]:
    msg = canonical_json_bytes(body_without_sig)
    if priv_key_path is not None and priv_key_path.is_file():
        key = pqsig.load_signing_key(priv_key_path)
        return [{"alg": pqsig.PROFILE_HYBRID, "kid": kid, "pq_kid": key.pq_kid or "", "sig": key.sign(msg)}]
    return [{"alg": "sha256", "kid": "none", "sig": base64.b64encode(hashlib.sha256(msg).digest()).decode("ascii")}]


def _in_window(ts: str, since: str | None, until: str | None) -> bool:
    if not ts:
        return True
    if since and ts < since:
        return False
    if until and ts > until:
        return False
    return True


def _parse_witness_file(path: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        rec = json.loads(s)
        if not isinstance(rec, dict):
            continue
        size = rec.get("size") or rec.get("count") or rec.get("seq")
        head = (
            rec.get("head_entry_hash")
            or rec.get("head_sha256")
            or rec.get("head")
            or rec.get("entry_hash")
            or rec.get("content_sha256")
        )
        if isinstance(size, int) and size >= 1 and isinstance(head, str):
            norm = head.removeprefix("sha256:").lower()
            if _HEX64_RE.fullmatch(norm):
                out.append({"size": size, "head_sha256": norm})
    return out


def _collect_raw_events(root: Path, cfg: GateConfig) -> list[dict[str, Any]]:
    """Collect chronological events from audit_log.jsonl, change records, and gate_receipt.json."""
    raw_events: list[dict[str, Any]] = []

    audit_path = root / cfg.audit_path
    if audit_path.is_file():
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict):
                raw_events.append(
                    {
                        "at": str(rec.get("ts") or ""),
                        "source": "audit_log",
                        "event": str(rec.get("event") or "audit.event"),
                        "payload": {
                            "decision": rec.get("decision"),
                            "details": rec.get("details") if isinstance(rec.get("details"), dict) else {},
                            "audit_hash": rec.get("hash"),
                            "audit_prev_hash": rec.get("prev_hash"),
                        },
                    }
                )

    for rec in list_records(root):
        raw_events.append(
            {
                "at": str(rec.get("at") or ""),
                "source": "change_record",
                "event": f"change.{rec.get('verdict', 'record')}",
                "payload": {
                    "change_seq": rec.get("seq"),
                    "verdict": rec.get("verdict"),
                    "verdict_note": rec.get("verdict_note"),
                    "changes": rec.get("changes", []),
                    "decision": rec.get("decision"),
                    "foreseen_changes_sha256": rec.get("foreseen_changes_sha256"),
                    "prev_record_sha256": rec.get("prev_record_sha256"),
                },
            }
        )

    receipt_path = root / cfg.receipt_path
    if receipt_path.is_file():
        try:
            rec = json.loads(receipt_path.read_text(encoding="utf-8"))
            if isinstance(rec, dict):
                raw_events.append(
                    {
                        "at": str(rec.get("ts_utc") or ""),
                        "source": "gate_receipt",
                        "event": "gate.receipt_snapshot",
                        "payload": {
                            "embodiment": rec.get("embodiment"),
                            "passed": rec.get("passed"),
                            "sim_only_passed": rec.get("sim_only_passed"),
                            "fingerprint": rec.get("fingerprint"),
                            "stages": [
                                {"name": st.get("name"), "status": st.get("status"), "summary": st.get("summary")}
                                for st in (rec.get("stages") or [])
                                if isinstance(st, dict)
                            ],
                        },
                    }
                )
        except Exception:
            pass

    raw_events.sort(key=lambda e: (e["at"], e["source"], e["event"]))
    return raw_events


def export_pld_evidence_bundle(
    workspace_root: Path | str,
    config: GateConfig | None = None,
    *,
    since: str | None = None,
    until: str | None = None,
    redact_secrets: bool = False,
    redact_fields: list[str] | tuple[str, ...] | None = None,
    redaction_reason: str = PLD_DEFAULT_REASON,
    witness_path: Path | str | None = None,
    extra_events: list[dict[str, Any]] | None = None,
    output_path: Path | str | None = None,
) -> dict[str, Any]:
    """Build and optionally write a signed Directive (EU) 2024/2853 Art. 9(4) incident evidence bundle."""
    root = Path(workspace_root).resolve()
    gate_yaml = root / "gate.yaml"
    cfg = config if config is not None else (GateConfig.load(gate_yaml) if gate_yaml.is_file() else GateConfig())

    priv_key_path, _ = _resolve_signing_key_path(root, cfg.private_key_path)
    from .gate import resolve_key_file

    pub_key_path = resolve_key_file(root / cfg.public_key_path) if cfg.public_key_path else None
    pub_jwk: dict[str, str] | None = None
    if pub_key_path is not None and pub_key_path.is_file():
        try:
            pub_jwk = public_pem_to_jwk(pub_key_path)
        except Exception:
            pub_jwk = None

    sensitive = set(DEFAULT_SENSITIVE_KEYS)
    if redact_fields:
        sensitive.update(str(f).strip().lower() for f in redact_fields if str(f).strip())
    sensitive_frozen = frozenset(sensitive)

    all_events = _collect_raw_events(root, cfg)
    if extra_events:
        for ev in extra_events:
            if isinstance(ev, dict):
                all_events.append(
                    {
                        "at": str(ev.get("at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
                        "source": str(ev.get("source") or "custom"),
                        "event": str(ev.get("event") or "custom.event"),
                        "payload": dict(ev.get("payload") or {}),
                    }
                )
        all_events.sort(key=lambda e: (e["at"], e["source"], e["event"]))

    # Build full hash chain first so windowed slices preserve exact seq and anchor_prev_sha256!
    full_chain: list[dict[str, Any]] = []
    prev_sha = GENESIS
    redacted_total = 0
    for seq, raw_ev in enumerate(all_events, start=1):
        payload = raw_ev["payload"]
        if redact_secrets:
            payload, rcount = _redact_obj(payload, sensitive_frozen, redaction_reason)
            redacted_total += rcount
        entry_body: dict[str, Any] = {
            "seq": seq,
            "at": raw_ev["at"],
            "source": raw_ev["source"],
            "event": raw_ev["event"],
            "payload": payload,
            "prev_sha256": prev_sha,
        }
        content_sha = hashlib.sha256(canonical_json_bytes(entry_body)).hexdigest()
        entry_with_hash = {**entry_body, "content_sha256": content_sha}
        sig = _sign_object(entry_with_hash, priv_key_path, cfg.signing_kid)
        entry_full = {**entry_with_hash, "signature": sig}
        full_chain.append(entry_full)
        prev_sha = content_sha

    selected: list[dict[str, Any]] = []
    anchor_prev = GENESIS
    for idx, entry in enumerate(full_chain):
        if _in_window(str(entry.get("at") or ""), since, until):
            if not selected and idx > 0:
                anchor_prev = str(full_chain[idx - 1]["content_sha256"])
            selected.append(entry)

    # Ensure contiguous slice (take contiguous span from first to last matched entry in window)
    if selected:
        first_seq = int(selected[0]["seq"])
        last_seq = int(selected[-1]["seq"])
        selected = full_chain[first_seq - 1 : last_seq]
        anchor_prev = GENESIS if first_seq == 1 else str(full_chain[first_seq - 2]["content_sha256"])

    generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    emb_name = cfg.embodiment or "unknown"
    bundle_id = f"pld-{root.name}-{emb_name}-{generated_at.replace(':', '').replace('-', '')}"

    witness_heads: list[dict[str, Any]] = []
    if witness_path is not None:
        wp = Path(witness_path).expanduser().resolve()
        if wp.is_file():
            witness_heads = _parse_witness_file(wp)

    bundle_body: dict[str, Any] = {
        "schema_version": PLD_SCHEMA_VERSION,
        "directive": "Directive (EU) 2024/2853",
        "bundle_id": bundle_id,
        "generated_at_utc": generated_at,
        "workspace": {
            "name": root.name,
            "embodiment": emb_name,
        },
        "window": {
            "since": since,
            "until": until,
        },
        "redaction_applied": bool(redact_secrets),
        "redacted_field_count": redacted_total,
        "anchor_prev_sha256": anchor_prev,
        "entries": selected,
        "statement": PLD_STATEMENT,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    if pub_jwk is not None:
        bundle_body["pubkey"] = pub_jwk
    if witness_heads:
        bundle_body["witness_heads"] = witness_heads

    bundle_sig = _sign_object(bundle_body, priv_key_path, cfg.signing_kid)
    bundle = {**bundle_body, "signature": bundle_sig}

    if output_path is not None:
        out_p = Path(output_path).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return bundle


@dataclass(frozen=True)
class PldVerifyResult:
    valid: bool
    entry_count: int
    redacted_field_count: int
    head_content_sha256: str | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entry_count": self.entry_count,
            "redacted_field_count": self.redacted_field_count,
            "head_content_sha256": self.head_content_sha256,
            "errors": list(self.errors),
        }


def _pub_from_jwk_or_pem(pub_jwk: Any, pub_pem_path: Path | None) -> pqsig.PublicKeys | None:
    """The verifying key: the given key file if any, else the bundle's embedded JWK.

    Pass ``public_key_path`` for an independent check; the embedded JWK only shows the bundle is
    self-consistent."""
    if pub_pem_path is not None and pub_pem_path.is_file():
        pub, _problem = pqsig.try_load_public_keys(pub_pem_path)
        if pub is not None:
            return pub
    if isinstance(pub_jwk, dict) and pub_jwk.get("kty") == "OKP" and pub_jwk.get("crv") == "Ed25519":
        try:
            return pqsig.load_public_keys(pub_jwk)
        except ValueError:
            return None
    return None


def _collect_tombstones(obj: Any, path: str, out: list[tuple[str, str, str]], errors: list[str]) -> None:
    if isinstance(obj, dict):
        if "redacted" in obj:
            if obj["redacted"] is True:
                sha = str(obj.get("sha256") or "").lower()
                reason = str(obj.get("reason") or "").strip()
                if not _HEX64_RE.fullmatch(sha):
                    errors.append(f"redacted tombstone at {path or '/'} has invalid sha256")
                elif not reason:
                    errors.append(f"redacted tombstone at {path or '/'} missing reason")
                else:
                    out.append((path or "/", sha, reason))
                return
            if obj["redacted"] is not False:
                errors.append(f"redacted field at {path or '/'} must be boolean")
                return
        for k, v in obj.items():
            tok = str(k).replace("~", "~0").replace("/", "~1")
            _collect_tombstones(v, f"{path}/{tok}", out, errors)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _collect_tombstones(v, f"{path}/{i}", out, errors)


def verify_pld_evidence_bundle(
    bundle_or_path: Path | str | dict[str, Any],
    *,
    public_key_path: Path | str | None = None,
    disclosed_values: dict[str, Any] | None = None,
    require_pq: bool = False,
) -> PldVerifyResult:
    """Offline fail-closed verification of a PLD (EU) 2024/2853 redacted evidence bundle."""
    if isinstance(bundle_or_path, dict):
        doc = bundle_or_path
    else:
        doc = json.loads(Path(bundle_or_path).read_text(encoding="utf-8"))
    errors: list[str] = []
    entries = doc.get("entries")
    if not isinstance(entries, list) or not entries:
        return PldVerifyResult(False, 0, 0, None, ["PLD bundle contains no entries"])

    pub_path = Path(public_key_path).expanduser().resolve() if public_key_path else None
    pub = _pub_from_jwk_or_pem(doc.get("pubkey"), pub_path)

    def _verify_sigs(obj: dict[str, Any], label: str) -> None:
        sigs = obj.get("signature") or []
        if not sigs:
            return
        msg = canonical_json_bytes({k: v for k, v in obj.items() if k != "signature"})
        for s in sigs:
            raw_alg = str(s.get("alg", ""))
            alg = raw_alg.lower()
            if raw_alg == pqsig.PROFILE_HYBRID or alg == "ed25519":
                if pub is None:
                    errors.append(f"{label}: public key missing")
                    return
                pq_kid = s.get("pq_kid")
                res = pqsig.verify(
                    pub,
                    msg,
                    s.get("sig") if isinstance(s.get("sig"), str) else None,
                    alg=raw_alg,
                    require_pq=require_pq,
                    pq_kid=pq_kid if isinstance(pq_kid, str) and pq_kid else None,
                )
                if not res.ok:
                    errors.append(f"{label}: signature rejected: {res.reason}")
                    return
            elif alg == "sha256":
                if pub is not None:
                    errors.append(f"{label}: sha256 downgrade rejected")
                    return
                if require_pq:
                    errors.append(f"{label}: digest only; --require-pq needs pqc-hybrid-v1")
                    return
                try:
                    raw = base64.b64decode(s.get("sig", ""), validate=True)
                except (binascii.Error, ValueError):
                    errors.append(f"{label}: invalid base64 signature")
                    return
                if raw != hashlib.sha256(msg).digest():
                    errors.append(f"{label}: sha256 digest mismatch")
                    return
            else:
                errors.append(f"{label}: unknown signature alg {alg!r}")
                return

    _verify_sigs(doc, "bundle")
    first_seq = int(entries[0].get("seq", 0))
    if first_seq < 1:
        return PldVerifyResult(False, 0, 0, None, ["entry 1: seq must be >= 1"])
    expected_prev = str(doc.get("anchor_prev_sha256") or GENESIS).lower()
    if first_seq > 1 and not doc.get("anchor_prev_sha256"):
        errors.append(f"windowed PLD bundle starting at seq {first_seq} requires anchor_prev_sha256")

    redacted_total = 0
    head_sha: str | None = None
    for idx, entry in enumerate(entries):
        want_seq = first_seq + idx
        seq = int(entry.get("seq", -1))
        if seq != want_seq:
            errors.append(f"entry {want_seq}: sequence number is {seq}, expected {want_seq}")
            break
        prev = str(entry.get("prev_sha256") or "").lower()
        if prev != expected_prev:
            errors.append(f"entry {seq}: prev_sha256 chain broken")
            break
        body_for_content = {
            k: v
            for k, v in entry.items()
            if k not in ("content_sha256", "entry_sha256", "record_sha256", "signature")
        }
        computed_content = hashlib.sha256(canonical_json_bytes(body_for_content)).hexdigest()
        claimed = str(entry.get("content_sha256") or "").lower()
        if claimed != computed_content:
            errors.append(f"entry {seq}: content_sha256 mismatch (tampering detected)")
            break
        tombstones: list[tuple[str, str, str]] = []
        _collect_tombstones(entry, "", tombstones, errors)
        redacted_total += len(tombstones)
        if disclosed_values:
            for ptr, expected_h, _reason in tombstones:
                key = f"{seq}:{ptr}"
                if key in disclosed_values:
                    val = disclosed_values[key]
                    if _sha256_value(val) != expected_h:
                        errors.append(f"entry {seq}: disclosed value at {ptr} does not match sha256 {expected_h}")
        _verify_sigs(entry, f"entry {seq}")
        expected_prev = computed_content
        head_sha = computed_content

    return PldVerifyResult(
        valid=len(errors) == 0,
        entry_count=len(entries),
        redacted_field_count=redacted_total,
        head_content_sha256=head_sha,
        errors=errors,
    )


__all__ = [
    "DEFAULT_SENSITIVE_KEYS",
    "PLD_DEFAULT_REASON",
    "PLD_SCHEMA_VERSION",
    "PLD_STATEMENT",
    "PldVerifyResult",
    "export_pld_evidence_bundle",
    "verify_pld_evidence_bundle",
]
