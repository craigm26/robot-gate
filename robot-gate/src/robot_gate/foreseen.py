"""Foreseen changes (draft format 0.1): the changes a cell's risk assessment planned for.

EU 2023/1230 Art. 3(16) treats a change as a substantial modification only when the
manufacturer did not foresee or plan it (and it affects safety). This file is where the
person who wrote the risk assessment declares, in advance, which changes are foreseen
and within what bounds. The change check then marks a matching change `inside`.

The file is YAML with a signature footer on its last line:

    # FORESEEN-SIG kid=<kid> pq_kid=<8 hex> sig=pqc-hybrid-v1.<ed25519>.<ml_dsa>

signed with Ed25519 and ML-DSA-65 (FIPS 204) over everything before the footer; both must
verify. Older files carry `sig=<base64 Ed25519>` and load as classical signature only, unless
the key has an ML-DSA-65 half.

It can be signed with the cell's key or with a different key (for example the
integrator's), set by `foreseen_public_key_path` in gate.yaml.

Matching never decides whether a change is substantial. It only says whether a change
falls inside what was declared; anything else goes to a person.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import pqsig

FORESEEN_VERSION = "0.1-draft"
DEFAULT_FILE = "foreseen_changes.yaml"

_SIG_RE = re.compile(
    r"\n# FORESEEN-SIG kid=(?P<kid>\S+)(?: pq_kid=(?P<pq_kid>[0-9a-f]{8}))? sig=(?P<sig>[A-Za-z0-9+/=_.-]+)\s*\Z"
)

# Allowed keys per rule kind. Unknown kinds or keys make the whole file invalid (fail closed).
RULE_KEYS: dict[str, set[str]] = {
    "limits": {"kind", "direction", "note"},
    "tool": {"kind", "allowed_tools", "max_payload_kg", "allow_remove", "note"},
    "hardware": {"kind", "remeasure", "note"},
    "task": {"kind", "paths", "note"},
    "checks": {"kind", "allow_added", "note"},
    "software": {"kind", "log_only", "review_on", "note"},
    "behaviour": {"kind", "sources", "requires", "note"},
}
BEHAVIOUR_SOURCES = {"prompt", "model", "policy"}
BEHAVIOUR_REQUIRES = {"envelope_unchanged"}
TOOL_ENTRY_KEYS = {"name", "family", "max_payload_kg", "tcp_offset_m", "driver"}


class ForeseenError(ValueError):
    pass


@dataclass(frozen=True)
class Foreseen:
    path: Path
    status: str  # valid | absent | unsigned | invalid_signature | invalid
    rules: list[dict[str, Any]] = field(default_factory=list)
    declared_by: str | None = None
    declared_on: str | None = None
    risk_assessment_ref: str | None = None
    kid: str | None = None
    sha256: str | None = None
    error: str | None = None
    profile: str | None = None  # pqc-hybrid-v1 | ed25519 (classical signature only)

    @property
    def usable(self) -> bool:
        return self.status == "valid"

    def summary(self) -> dict[str, Any]:
        return {
            "path": self.path.name,
            "status": self.status,
            "sha256": self.sha256,
            "kid": self.kid,
            "signature_profile": self.profile,
            "declared_by": self.declared_by,
            "declared_on": self.declared_on,
            "risk_assessment_ref": self.risk_assessment_ref,
            "error": self.error,
        }


def _split(text: str) -> tuple[str, str | None, str | None]:
    m = _SIG_RE.search(text)
    if m is None:
        return text, None, None
    return text[: m.start()], m.group("kid"), m.group("sig")


def _pq_kid(text: str) -> str | None:
    m = _SIG_RE.search(text)
    return m.group("pq_kid") if m else None


def validate(data: Any) -> list[dict[str, Any]]:
    """Return the rules, or raise ForeseenError naming the first problem."""
    if not isinstance(data, dict):
        raise ForeseenError("file must be a YAML mapping")
    if str(data.get("version")) != FORESEEN_VERSION:
        raise ForeseenError(f"version must be '{FORESEEN_VERSION}', got {data.get('version')!r}")
    for key in ("declared_by", "risk_assessment_ref"):
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise ForeseenError(f"'{key}' is required: who declared these changes, and in which risk assessment")
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ForeseenError("'rules' must be a non-empty list")
    for i, r in enumerate(rules):
        if not isinstance(r, dict) or r.get("kind") not in RULE_KEYS:
            raise ForeseenError(f"rules[{i}]: kind must be one of {sorted(RULE_KEYS)}")
        extra = set(r) - RULE_KEYS[r["kind"]]
        if extra:
            raise ForeseenError(f"rules[{i}] ({r['kind']}): unknown key(s) {sorted(extra)}")
        k = r["kind"]
        if k == "limits" and r.get("direction") != "tighter_only":
            raise ForeseenError(f"rules[{i}] (limits): direction must be 'tighter_only'")
        if k == "tool":
            tools = r.get("allowed_tools")
            if not isinstance(tools, list) or not tools:
                raise ForeseenError(f"rules[{i}] (tool): allowed_tools must be a non-empty list")
            for j, t in enumerate(tools):
                if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                    raise ForeseenError(f"rules[{i}].allowed_tools[{j}]: each tool needs a name")
                bad = set(t) - TOOL_ENTRY_KEYS
                if bad:
                    raise ForeseenError(f"rules[{i}].allowed_tools[{j}]: unknown key(s) {sorted(bad)}")
        if k == "task" and not (
            isinstance(r.get("paths"), list) and r["paths"] and all(isinstance(p, str) for p in r["paths"])
        ):
            raise ForeseenError(f"rules[{i}] (task): paths must be a non-empty list of patterns like 'skills/*'")
        if k == "behaviour":
            srcs, reqs = r.get("sources"), r.get("requires", ["envelope_unchanged"])
            if not (isinstance(srcs, list) and srcs and set(srcs) <= BEHAVIOUR_SOURCES):
                raise ForeseenError(f"rules[{i}] (behaviour): sources must be a non-empty list from {sorted(BEHAVIOUR_SOURCES)}")
            if not (isinstance(reqs, list) and set(reqs) <= BEHAVIOUR_REQUIRES):
                raise ForeseenError(f"rules[{i}] (behaviour): requires must be a list from {sorted(BEHAVIOUR_REQUIRES)}")
        if k == "software" and r.get("review_on", "major_version") not in ("major_version", "any"):
            raise ForeseenError(f"rules[{i}] (software): review_on must be 'major_version' or 'any'")
    return rules


def load(path: Path, public_key_path: Path | None, *, require_pq: bool = False) -> Foreseen:
    if not path.exists():
        return Foreseen(path, "absent")
    raw = path.read_text(encoding="utf-8")
    sha = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    body, kid, sig = _split(raw)
    try:
        data = yaml.safe_load(body)
        rules = validate(data)
    except (yaml.YAMLError, ForeseenError) as exc:
        return Foreseen(path, "invalid", sha256=sha, kid=kid, error=str(exc))
    raw_declared_on = data.get("declared_on")
    declared_on = str(raw_declared_on).strip() if raw_declared_on is not None and str(raw_declared_on).strip() else None
    base = dict(path=path, rules=rules, declared_by=data["declared_by"],
                declared_on=declared_on,
                risk_assessment_ref=data["risk_assessment_ref"], kid=kid, sha256=sha)
    if sig is None:
        return Foreseen(status="unsigned", error="file has no FORESEEN-SIG footer; run `robot-gate foreseen sign`", **base)
    if public_key_path is None or not public_key_path.exists():
        return Foreseen(status="invalid_signature", error=f"public key not found: {public_key_path}", **base)
    pub, problem = pqsig.try_load_public_keys(public_key_path)
    if pub is None:
        return Foreseen(status="invalid_signature", error=problem, **base)
    res = pqsig.verify(pub, body.rstrip("\n").encode("utf-8"), sig, require_pq=require_pq, pq_kid=_pq_kid(raw))
    if not res.ok:
        return Foreseen(status="invalid_signature", error=f"signature rejected: {res.reason}", profile=res.profile, **base)
    return Foreseen(status="valid", profile=res.profile, **base)


def sign(path: Path, private_key_path: Path, kid: str) -> None:
    raw = path.read_text(encoding="utf-8")
    body, _, _ = _split(raw)
    validate(yaml.safe_load(body))  # never sign a file that would not load
    if "REPLACE:" in body:
        raise ForeseenError("fill in the REPLACE: placeholders (declared_by, risk_assessment_ref) before signing")
    body = body.rstrip("\n")
    key = pqsig.load_signing_key(private_key_path)
    sig = key.sign(body.encode("utf-8"))
    path.write_text(f"{body}\n# FORESEEN-SIG kid={kid} pq_kid={key.pq_kid} sig={sig}\n", encoding="utf-8")


def template(state: dict[str, Any]) -> str:
    """A starting file built from the cell as it is now. A person edits it before signing."""
    tools = []
    for name, t in sorted(((state.get("tools") or {}).get("items") or {}).items()):
        tools.append({"name": name, "family": t.get("family"), "max_payload_kg": t.get("max_payload_kg")})
    rules: list[dict[str, Any]] = [
        {"kind": "limits", "direction": "tighter_only"},
        {"kind": "hardware", "remeasure": True},
        {"kind": "task", "paths": ["skills/*", "policies/*"]},
        {"kind": "checks", "allow_added": True},
        {"kind": "software", "log_only": True, "review_on": "major_version"},
    ]
    kinds = sorted({v["kind"] for v in ((state.get("behaviour") or {}).get("sources") or {}).values()})
    if kinds:
        rules.append({"kind": "behaviour", "sources": kinds, "requires": ["envelope_unchanged"]})
    if tools:
        rules.insert(1, {"kind": "tool", "allowed_tools": tools,
                         "max_payload_kg": max(float(t["max_payload_kg"] or 0) for t in tools),
                         "allow_remove": True})
    doc = {
        "version": FORESEEN_VERSION,
        "declared_by": "REPLACE: the person or company that wrote the risk assessment",
        "declared_on": time.strftime("%Y-%m-%d", time.gmtime()),
        "risk_assessment_ref": "REPLACE: document id and revision, e.g. RA-2027-014 rev B",
        "rules": rules,
    }
    head = (
        "# Foreseen changes for this cell (draft format 0.1).\n"
        "# Declare only changes your risk assessment actually covers. Anything not listed\n"
        "# goes to a named person for review. Edit, then: robot-gate foreseen sign --dir .\n"
    )
    return head + yaml.safe_dump(doc, sort_keys=False)


# ---------------------------------------------------------------- matching


def _major(v: str | None) -> tuple[int, ...] | None:
    """Breaking-change part of a version: (major,) or (0, minor) for 0.x versions."""
    if not v:
        return None
    nums = [int(x) for x in re.findall(r"\d+", v)[:2]] + [0, 0]
    return (nums[0],) if nums[0] > 0 else (0, nums[1])


def _tool_ok(rule: dict[str, Any], name: str | None, after_tools: dict[str, Any]) -> tuple[bool, str]:
    if name is None:
        return False, "no tool named"
    declared = {t["name"]: t for t in rule["allowed_tools"]}
    if name not in declared:
        return False, f"tool '{name}' is not in the declared tools"
    actual = after_tools.get(name)
    if actual is None:
        return False, f"tool '{name}' not found in ROBOT.md"
    for key, want in declared[name].items():
        if key == "name":
            continue
        have = actual.get(key)
        if key == "max_payload_kg":
            if have is None or float(have) > float(want):
                return False, f"tool '{name}' payload {have} kg is above the declared {want} kg"
        elif have != want:
            return False, f"tool '{name}' {key} is {have!r}, declared {want!r}"
    cap = rule.get("max_payload_kg")
    if cap is not None and float(actual.get("max_payload_kg") or 0) > float(cap):
        return False, f"tool '{name}' payload is above the cell's declared {cap} kg"
    return True, f"tool '{name}' matches the declared tool"


def match(
    change: dict[str, Any],
    rules: list[dict[str, Any]],
    after: dict[str, Any],
    context: dict[str, Any] | None = None,
) -> tuple[str, int | None, str]:
    """Return (result, rule index or None, reason). result is 'inside' or 'review'.

    `context` carries facts about the whole record, e.g. `envelope_unchanged`.
    """
    context = context or {}
    kind, fld, direction = change["kind"], change["field"], change["direction"]
    if kind == "foreseen":
        return "review", None, "a change to the foreseen changes file itself always needs a person"
    for i, r in enumerate(rules):
        if r["kind"] != kind:
            continue
        if kind == "limits":
            if direction == "tighter":
                return "inside", i, "stricter than before (declared: tighter only)"
            return "review", None, f"limit change is {direction}; only tighter changes are declared"
        if kind == "tool":
            items = ((after.get("tools") or {}).get("items")) or {}
            if fld == "active":
                ok, why = _tool_ok(r, (after.get("tools") or {}).get("active"), items)
            else:
                name = fld.split(".")[1] if fld.startswith("items.") else None
                if direction == "removed":
                    ok, why = bool(r.get("allow_remove", False)), "tool removal declared" if r.get("allow_remove") else "tool removal not declared"
                else:
                    ok, why = _tool_ok(r, name, items)
            return ("inside", i, why) if ok else ("review", None, why)
        if kind == "hardware":
            if fld.startswith("actuators."):
                return "review", None, "actuator added or removed; only re-measuring is declared"
            if r.get("remeasure"):
                return "inside", i, "baseline re-measured with the same actuators (declared)"
        if kind == "task":
            if any(fnmatch.fnmatch(fld, p) for p in r["paths"]):
                return "inside", i, "task file matches a declared path"
            return "review", None, "task file is outside the declared paths"
        if kind == "checks":
            if direction in ("tighter", "added") and r.get("allow_added"):
                return "inside", i, "test case added (declared)"
            return "review", None, "test case removed or changed"
        if kind == "behaviour":
            source = fld.split(".", 1)[0]
            if source not in r["sources"]:
                return "review", None, f"{source} changes are not declared"
            if "envelope_unchanged" in r.get("requires", ["envelope_unchanged"]) and not context.get("envelope_unchanged"):
                return "review", None, f"{source} changed while the limits changed too; declared only with the limits unchanged"
            return "inside", i, f"{source} change with the limits unchanged (declared)"
        if kind == "software" and r.get("log_only"):
            if r.get("review_on", "major_version") == "any":
                return "review", None, "every software change is declared for review"
            left, _, new = change["summary"].partition(" -> ")
            old = left[len(fld) + 1:] if left.startswith(fld + " ") else ""
            missing = "not installed"
            if not old or not new or missing in (old, new) or _major(old) != _major(new):
                return "review", None, "major version change or package added/removed"
            return "inside", i, "minor or patch version (declared: log only)"
    return "review", None, f"no declared rule covers this {kind} change"
