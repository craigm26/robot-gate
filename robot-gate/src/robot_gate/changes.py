"""Change check, milestone 1: record what changed in a cell, re-run the gate, sign the record.

A change record lists facts about one change to a cell: what changed (limits, tool,
hardware, task, checks, software), whether the cell still passes its pre-flight checks,
and a verdict. It never decides whether a change is a substantial modification under
EU 2023/1230 Art. 3(16); people decide that.

Verdicts: `baseline` (first record), `inside` (every change matches the signed
foreseen-changes file and the checks pass), `review` (a named person must confirm or
reject it), `blocked` (the checks fail). A person's decision is its own record,
`confirmed` or `rejected`. Changes are always compared with the last accepted state
(baseline, inside or confirmed), so a reviewer sees everything since then.

Files, under `.robot-gate/changes/`:
  <seq>.json         the signed record, hash-chained to the previous one
  <seq>.state.json   the parsed cell state the record describes (the next record's "before")
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time
from dataclasses import asdict, dataclass
from importlib import metadata as _md
from pathlib import Path
from typing import Any

import yaml

from . import SAFETY_BOUNDARY_STATEMENT, pqsig
from . import foreseen as fs
from .audit import append_audit_record
from .bounded_bridge import build_envelope_doc, canonical_json_bytes
from .fingerprint import compute_fingerprint, sha256_file
from .gate import GateConfig, GateReceipt
from .gate import resolve_key_file as _rkf
from .manifest import load_manifest

CHANGE_RECORD_VERSION = "0.1-draft"
STATE_VERSION = "0.1-draft"
CHANGES_DIR = ".robot-gate/changes"
GENESIS = "0" * 64

RECORD_STATEMENT = (
    "This record lists facts about a change to the cell. It does not decide whether the "
    "change is a substantial modification under EU 2023/1230 Art. 3(16); the manufacturer, "
    "integrator or their consultant decides that."
)

SOFTWARE_PACKAGES = (
    "robot-gate",
    "graft-core",
    "bounded-embodiment",
    "robot-md-gateway",
    "so-arm101-actuator",
)

# Limits where a lower number is stricter, and where a higher number is stricter.
_LOWER_IS_TIGHTER = (
    "max_tcp_velocity_mps",
    "max_contact_force_n",
    "max_temp_c",
    "max_joint_drift_rad",
    "max_tcp_drift_mm",
)
_HIGHER_IS_TIGHTER = ("min_bus_voltage_v",)
_TOOL_LOWER_IS_TIGHTER = ("max_payload_kg", "max_accel_mps2", "fragile_mode_cap_n")


# ---------------------------------------------------------------- state capture


def _jsonable(obj: Any) -> Any:
    return json.loads(json.dumps(obj, default=str))


def _sha(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def _software_versions() -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for pkg in SOFTWARE_PACKAGES:
        try:
            out[pkg] = _md.version(pkg)
        except _md.PackageNotFoundError:
            out[pkg] = None
    return out


def _find_rrn(data: dict[str, Any]) -> str | None:
    meta = data.get("metadata")
    for raw in (data.get("rrn"), meta.get("rrn") if isinstance(meta, dict) else None):
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _box(b: Any) -> dict[str, list[float]]:
    return {"min": [float(v) for v in b.bmin], "max": [float(v) for v in b.bmax]}


def _manifest_body_sha256(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    from .manifest import _strip_sig_footer

    body, _kid, _sig = _strip_sig_footer(text)
    return hashlib.sha256(body.rstrip("\n").encode("utf-8")).hexdigest()


def capture_state(root: Path, config: GateConfig) -> dict[str, Any]:
    """Parse the cell into the plain state the change check compares."""
    root = root.resolve()
    fp = compute_fingerprint(root, [Path(p) for p in config.watched_paths])
    state: dict[str, Any] = {
        "state_version": STATE_VERSION,
        "fingerprint": fp.digest,
        "files": fp.files,
        "software": _software_versions(),
        "rrn": None,
        "embodiment": None,
        "manifest_error": None,
        "limits": None,
        "tools": None,
        "envelope_sha256": None,
        # ROBOT.md without its ROBOT-MD-SIG footer. ML-DSA-65 signatures are randomized, so
        # re-signing an unchanged ROBOT.md changes the file bytes but not this hash.
        "manifest_body_sha256": _manifest_body_sha256(root / config.manifest_path),
    }

    try:
        manifest = load_manifest(root / config.manifest_path)
        emb = manifest.get_embodiment(config.embodiment)
        state["rrn"] = _find_rrn(manifest.data)
        state["embodiment"] = emb.name
        state["limits"] = {
            "workspace": _box(emb.workspace),
            "exclusions": {ex.name: _box(ex) for ex in emb.exclusions},
            "allowed_actions": sorted(emb.allowed_tools),
            **{k: float(getattr(emb, k)) for k in _LOWER_IS_TIGHTER + _HIGHER_IS_TIGHTER},
        }
        items: dict[str, Any] = {}
        for ee in emb.end_effectors or ((emb.end_effector,) if emb.end_effector else ()):
            items[ee.name] = _jsonable(asdict(ee))
        state["tools"] = {
            "active": emb.end_effector.name if emb.end_effector else None,
            "items": items,
        }
        state["envelope_sha256"] = _sha(
            build_envelope_doc(
                machine_id=emb.name,
                workspace_min=emb.workspace.bmin,
                workspace_max=emb.workspace.bmax,
                exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
                max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
                max_contact_force_n=emb.max_contact_force_n,
            )
        )
    except Exception as exc:  # noqa: BLE001 - an unreadable manifest is itself a recorded fact
        state["manifest_error"] = str(exc)

    profile = root / config.hardware_profile_path
    hw: dict[str, Any] = {"actuators": None, "profile_sha256": None}
    if profile.exists():
        hw["profile_sha256"] = sha256_file(profile)
        try:
            raw = json.loads(profile.read_text(encoding="utf-8"))
            hw["actuators"] = sorted(str(a.get("name")) for a in raw.get("actuators", []))
        except Exception:  # noqa: BLE001
            hw["actuators"] = None
    state["hardware"] = hw

    gate_yaml = root / "gate.yaml"
    checks: dict[str, Any] = {"nominal": [], "adversarial": []}
    if gate_yaml.exists():
        try:
            raw = yaml.safe_load(gate_yaml.read_text(encoding="utf-8")) or {}
            for key, out in (("nominal_cases", "nominal"), ("adversarial_cases", "adversarial")):
                cases = raw.get(key) or []
                checks[out] = sorted(
                    str(c.get("name", f"case_{i}")) if isinstance(c, dict) else f"case_{i}"
                    for i, c in enumerate(cases)
                )
        except Exception:  # noqa: BLE001
            pass
    state["checks"] = checks

    state["behaviour"] = _capture_behaviour(root, config)
    state["cell_memory"] = _capture_cell_memory(root)

    fpath = root / config.foreseen_path
    state["foreseen_sha256"] = sha256_file(fpath) if fpath.exists() else None

    task_roots = tuple(p.rstrip("/") + "/" for p in config.watched_paths if p in ("skills", "policies"))
    state["tasks"] = {k: v for k, v in fp.files.items() if k.startswith(task_roots)}
    return state


def _capture_cell_memory(root: Path) -> dict[str, Any] | None:
    """Capture active Cell Swap Memory pack_sha256 and pinned active adapter SHA-256 digests."""
    mem_path = root / ".robot-gate" / "memory" / "cell_memory.graftmem.json"
    if not mem_path.is_file():
        return None
    try:
        raw = json.loads(mem_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("cell_memory.graftmem.json must be a JSON object")
    except Exception as exc:  # noqa: BLE001
        return {
            "error": f"cell_memory.graftmem.json unreadable: {exc}",
            "pack_id": None,
            "memory_pack_sha256": sha256_file(mem_path),
            "adapter_sha256": None,
            "active_adapters": {},
        }
    active_adapters: dict[str, dict[str, Any]] = {}
    for ad in raw.get("adapters") or []:
        if isinstance(ad, dict) and ad.get("active") and ad.get("id"):
            aid = str(ad["id"])
            active_adapters[aid] = {
                "kind": ad.get("kind"),
                "backend": ad.get("backend"),
                "adapter_sha256": ad.get("sha256"),
            }
    primary_adapter_sha = next(
        (v["adapter_sha256"] for _, v in sorted(active_adapters.items()) if v.get("adapter_sha256")),
        None,
    )
    return {
        "error": None,
        "pack_id": raw.get("pack_id"),
        "memory_pack_sha256": raw.get("pack_sha256") or sha256_file(mem_path),
        "adapter_sha256": primary_adapter_sha,
        "active_adapters": active_adapters,
    }


BEHAVIOUR_KINDS = ("prompt", "model", "policy")


def _capture_behaviour(root: Path, config: GateConfig) -> dict[str, Any] | None:
    """The cell's declared behaviour sources, each reduced to one comparable value.

    behaviour.yaml lists where the robot's behaviour comes from, for example:

        sources:
          - {name: system prompt, kind: prompt, path: prompts/system.md}
          - {name: planner, kind: model, id: claude-opus-5-5}
          - {name: grasp policy, kind: policy, path: policies/grasp.onnx}

    A `path` is hashed; an `id` is kept as written (with an optional `sha256`
    for a checkpoint). The gateway cannot see which model sends a command, so
    this file is the declaration a person keeps true; the change check records
    every change to it.
    """
    path = root / config.behaviour_path
    if not path.exists():
        return None
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        sources = raw.get("sources")
        if not isinstance(sources, list):
            raise ValueError("'sources' must be a list")
    except Exception as exc:  # noqa: BLE001 - an unreadable file is a recorded fact
        return {"error": f"{config.behaviour_path} could not be read: {exc}", "sources": {}}
    out: dict[str, Any] = {}
    errors: list[str] = []
    for i, src in enumerate(sources):
        if not isinstance(src, dict) or not isinstance(src.get("name"), str) or src.get("kind") not in BEHAVIOUR_KINDS:
            errors.append(f"sources[{i}] needs a name and a kind in {list(BEHAVIOUR_KINDS)}")
            continue
        if isinstance(src.get("path"), str):
            f = (root / src["path"]).resolve()
            value = f"sha256:{sha256_file(f)}" if f.is_file() else "missing file"
        elif isinstance(src.get("id"), str):
            value = src["id"] + (f" sha256:{src['sha256']}" if isinstance(src.get("sha256"), str) else "")
        else:
            errors.append(f"sources[{i}] ({src['name']}) needs a path or an id")
            continue
        out[src["name"]] = {"kind": src["kind"], "value": value}
    return {"error": "; ".join(errors) or None, "sources": out}


# ---------------------------------------------------------------- classification


@dataclass(frozen=True)
class Change:
    kind: str  # limits | tool | hardware | task | checks | software | manifest | config
    field: str
    direction: str  # tighter | looser | changed | added | removed | logged
    summary: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _box_relation(old: dict[str, list[float]], new: dict[str, list[float]]) -> str:
    """'inside' if new sits within old, 'outside' if new contains old, else 'other'."""
    new_in_old = all(n >= o for n, o in zip(new["min"], old["min"])) and all(
        n <= o for n, o in zip(new["max"], old["max"])
    )
    old_in_new = all(o >= n for n, o in zip(new["min"], old["min"])) and all(
        o <= n for n, o in zip(new["max"], old["max"])
    )
    if new_in_old and not old_in_new:
        return "inside"
    if old_in_new and not new_in_old:
        return "outside"
    return "other"


def _fmt_box(b: dict[str, list[float]]) -> str:
    return "x {:g}..{:g}, y {:g}..{:g}, z {:g}..{:g} m".format(
        b["min"][0], b["max"][0], b["min"][1], b["max"][1], b["min"][2], b["max"][2]
    )


def _diff_limits(old: dict[str, Any], new: dict[str, Any]) -> list[Change]:
    out: list[Change] = []
    if old["workspace"] != new["workspace"]:
        rel = _box_relation(old["workspace"], new["workspace"])
        direction = {"inside": "tighter", "outside": "looser"}.get(rel, "changed")
        out.append(Change("limits", "workspace", direction,
                          f"keep-in workspace {_fmt_box(old['workspace'])} -> {_fmt_box(new['workspace'])}"))
    oex, nex = old["exclusions"], new["exclusions"]
    for name in sorted(set(nex) - set(oex)):
        out.append(Change("limits", f"exclusions.{name}", "tighter", f"keep-out zone '{name}' added"))
    for name in sorted(set(oex) - set(nex)):
        out.append(Change("limits", f"exclusions.{name}", "looser", f"keep-out zone '{name}' removed"))
    for name in sorted(set(oex) & set(nex)):
        if oex[name] != nex[name]:
            # A keep-out that grows to contain the old one is stricter.
            rel = _box_relation(oex[name], nex[name])
            direction = {"outside": "tighter", "inside": "looser"}.get(rel, "changed")
            out.append(Change("limits", f"exclusions.{name}", direction,
                              f"keep-out zone '{name}' {_fmt_box(oex[name])} -> {_fmt_box(nex[name])}"))
    oa, na = set(old["allowed_actions"]), set(new["allowed_actions"])
    for a in sorted(na - oa):
        out.append(Change("limits", "allowed_actions", "looser", f"action '{a}' now allowed"))
    for a in sorted(oa - na):
        out.append(Change("limits", "allowed_actions", "tighter", f"action '{a}' no longer allowed"))
    for k in _LOWER_IS_TIGHTER + _HIGHER_IS_TIGHTER:
        if old[k] != new[k]:
            lower = new[k] < old[k]
            tighter = lower if k in _LOWER_IS_TIGHTER else not lower
            out.append(Change("limits", k, "tighter" if tighter else "looser", f"{k} {old[k]:g} -> {new[k]:g}"))
    return out


def _diff_tools(old: dict[str, Any], new: dict[str, Any]) -> list[Change]:
    out: list[Change] = []
    if old["active"] != new["active"]:
        out.append(Change("tool", "active", "changed", f"active tool '{old['active']}' -> '{new['active']}'"))
    oi, ni = old["items"], new["items"]
    for name in sorted(set(ni) - set(oi)):
        out.append(Change("tool", f"items.{name}", "added",
                          f"tool '{name}' added ({ni[name].get('family')}, max payload {ni[name].get('max_payload_kg')} kg)"))
    for name in sorted(set(oi) - set(ni)):
        out.append(Change("tool", f"items.{name}", "removed", f"tool '{name}' removed"))
    for name in sorted(set(oi) & set(ni)):
        o, n = oi[name], ni[name]
        for key in sorted(set(o) | set(n)):
            if o.get(key) == n.get(key):
                continue
            ov, nv = o.get(key), n.get(key)
            if key in _TOOL_LOWER_IS_TIGHTER and isinstance(ov, (int, float)) and isinstance(nv, (int, float)):
                direction = "tighter" if nv < ov else "looser"
            else:
                direction = "changed"
            out.append(Change("tool", f"items.{name}.{key}", direction, f"tool '{name}' {key} {ov} -> {nv}"))
    return out


def _diff_files(kind: str, old: dict[str, str], new: dict[str, str], noun: str) -> list[Change]:
    out: list[Change] = []
    for k in sorted(set(new) - set(old)):
        out.append(Change(kind, k, "added", f"{noun} {k} added"))
    for k in sorted(set(old) - set(new)):
        out.append(Change(kind, k, "removed", f"{noun} {k} removed"))
    for k in sorted(set(old) & set(new)):
        if old[k] != new[k]:
            out.append(Change(kind, k, "changed", f"{noun} {k} changed"))
    return out


def classify(before: dict[str, Any], after: dict[str, Any], config: GateConfig) -> list[Change]:
    """Deterministic list of what changed between two captured states."""
    out: list[Change] = []

    if after.get("manifest_error"):
        out.append(Change("manifest", config.manifest_path, "changed",
                          f"ROBOT.md could not be read: {after['manifest_error']}"))
    elif before.get("embodiment") != after.get("embodiment"):
        out.append(Change("manifest", "embodiment", "changed",
                          f"embodiment '{before.get('embodiment')}' -> '{after.get('embodiment')}'"))
    elif before.get("limits") and after.get("limits"):
        out += _diff_limits(before["limits"], after["limits"])
        out += _diff_tools(before["tools"], after["tools"])
    elif before.get("manifest_error"):
        out.append(Change("manifest", config.manifest_path, "changed", "ROBOT.md readable again"))

    bh, ah = before.get("hardware", {}), after.get("hardware", {})
    if bh.get("actuators") != ah.get("actuators") and ah.get("actuators") is not None:
        ob, nb = set(bh.get("actuators") or []), set(ah["actuators"])
        for a in sorted(nb - ob):
            out.append(Change("hardware", f"actuators.{a}", "added", f"actuator '{a}' added"))
        for a in sorted(ob - nb):
            out.append(Change("hardware", f"actuators.{a}", "removed", f"actuator '{a}' removed"))
    elif bh.get("profile_sha256") != ah.get("profile_sha256"):
        out.append(Change("hardware", config.hardware_profile_path, "changed",
                          "hardware baseline re-measured (same actuators)"))

    out += _diff_files("task", before.get("tasks", {}), after.get("tasks", {}), "task file")

    bc, ac = before.get("checks", {}), after.get("checks", {})
    for group, removed_dir in (("adversarial", "looser"), ("nominal", "changed")):
        ob, nb = set(bc.get(group, [])), set(ac.get(group, []))
        for c in sorted(nb - ob):
            out.append(Change("checks", f"{group}.{c}", "tighter" if group == "adversarial" else "added",
                              f"{group} test case '{c}' added"))
        for c in sorted(ob - nb):
            out.append(Change("checks", f"{group}.{c}", removed_dir, f"{group} test case '{c}' removed"))

    for pkg in SOFTWARE_PACKAGES:
        ov, nv = before.get("software", {}).get(pkg), after.get("software", {}).get(pkg)
        if ov != nv:
            out.append(Change("software", pkg, "logged", f"{pkg} {ov or 'not installed'} -> {nv or 'not installed'}"))

    bb = (before.get("behaviour") or {}).get("sources", {})
    ab = (after.get("behaviour") or {}).get("sources", {})
    if (after.get("behaviour") or {}).get("error"):
        out.append(Change("manifest", config.behaviour_path, "changed", after["behaviour"]["error"]))
    for name in sorted(set(ab) - set(bb)):
        out.append(Change("behaviour", f"{ab[name]['kind']}.{name}", "added",
                          f"{ab[name]['kind']} '{name}' added ({ab[name]['value'][:40]})"))
    for name in sorted(set(bb) - set(ab)):
        out.append(Change("behaviour", f"{bb[name]['kind']}.{name}", "removed",
                          f"{bb[name]['kind']} '{name}' removed"))
    for name in sorted(set(ab) & set(bb)):
        if ab[name] != bb[name]:
            o, n = bb[name], ab[name]
            what = (f"{n['kind']} '{name}' {o['value'][:40]} -> {n['value'][:40]}" if n["kind"] == "model"
                    else f"{n['kind']} '{name}' changed")
            out.append(Change("behaviour", f"{n['kind']}.{name}", "changed", what))

    if before.get("foreseen_sha256") != after.get("foreseen_sha256"):
        what = "removed" if after.get("foreseen_sha256") is None else (
            "added" if before.get("foreseen_sha256") is None else "changed")
        out.append(Change("foreseen", config.foreseen_path, what, f"foreseen changes file {what}"))

    bm = before.get("cell_memory")
    am = after.get("cell_memory")
    if bm != am:
        bm_sha = bm.get("memory_pack_sha256") if isinstance(bm, dict) else None
        am_sha = am.get("memory_pack_sha256") if isinstance(am, dict) else None
        if bm_sha != am_sha:
            if bm_sha is None:
                direction = "added"
                summary = f"cell memory pack '{am.get('pack_id')}' initialized (memory_pack_sha256:{str(am_sha)[:12]})"
            elif am_sha is None:
                direction = "removed"
                summary = f"cell memory pack '{bm.get('pack_id')}' removed"
            else:
                direction = "changed"
                summary = (
                    f"cell memory pack '{bm.get('pack_id')}' -> '{am.get('pack_id')}' "
                    f"(memory_pack_sha256 {str(bm_sha)[:12]} -> {str(am_sha)[:12]})"
                )
            out.append(Change("memory", "memory_pack_sha256", direction, summary))

        b_ads = (bm.get("active_adapters") or {}) if isinstance(bm, dict) else {}
        a_ads = (am.get("active_adapters") or {}) if isinstance(am, dict) else {}
        for aid in sorted(set(a_ads) - set(b_ads)):
            sha_s = str(a_ads[aid].get("adapter_sha256") or "")[:12]
            out.append(
                Change(
                    "memory",
                    f"adapter_sha256.{aid}",
                    "added",
                    f"active adapter '{aid}' ({a_ads[aid].get('kind')}) activated (adapter_sha256:{sha_s})",
                )
            )
        for aid in sorted(set(b_ads) - set(a_ads)):
            out.append(
                Change(
                    "memory",
                    f"adapter_sha256.{aid}",
                    "removed",
                    f"active adapter '{aid}' deactivated",
                )
            )
        for aid in sorted(set(a_ads) & set(b_ads)):
            old_sha = b_ads[aid].get("adapter_sha256")
            new_sha = a_ads[aid].get("adapter_sha256")
            if old_sha != new_sha:
                out.append(
                    Change(
                        "memory",
                        f"adapter_sha256.{aid}",
                        "changed",
                        f"active adapter '{aid}' adapter_sha256 {str(old_sha)[:12]} -> {str(new_sha)[:12]}",
                    )
                )

    # Any watched file whose change is not explained above (ROBOT.md prose, gate.yaml settings).
    explained = ({config.foreseen_path, config.hardware_profile_path, config.behaviour_path}
                 | set(after.get("tasks", {})) | set(before.get("tasks", {})))
    if any(c.kind in ("limits", "tool", "manifest") for c in out):
        explained.add(config.manifest_path)
    if any(c.kind == "checks" for c in out):
        explained.add("gate.yaml")
    mb, ma = before.get("manifest_body_sha256"), after.get("manifest_body_sha256")
    if mb is not None and mb == ma:
        explained.add(config.manifest_path)  # re-signed only; the signed content is the same
    bf, af = before.get("files", {}), after.get("files", {})
    for k in sorted(set(bf) | set(af)):
        if k in explained or bf.get(k) == af.get(k):
            continue
        out.append(Change("config", k, "changed", f"{k} changed (no limit, tool or test case changed)"))
    return out


# ---------------------------------------------------------------- records


def _changes_dir(root: Path) -> Path:
    return root / CHANGES_DIR


def list_records(root: Path) -> list[dict[str, Any]]:
    d = _changes_dir(root)
    if not d.exists():
        return []
    recs = []
    for p in d.glob("*.json"):
        if p.name.endswith(".state.json"):
            continue
        recs.append(json.loads(p.read_text(encoding="utf-8")))
    return sorted(recs, key=lambda r: int(r["seq"]))


def record_sha256(record: dict[str, Any]) -> str:
    return _sha(record)


def _body(record: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k != "signature"}


def _sign_hybrid(msg: bytes, private_key_path: Path) -> tuple[str, str | None]:
    """pqc-hybrid-v1 signature (Ed25519 + ML-DSA-65) over ``msg``; returns (value, pq_kid)."""
    key = pqsig.load_signing_key(private_key_path)
    return key.sign(msg), key.pq_kid


def _sign(
    body: dict[str, Any],
    private_key_path: Path | None,
    kid: str,
    *,
    approver_key_path: Path | None = None,
    approver_kid: str | None = None,
    approver_id: str | None = None,
) -> list[dict[str, str]]:
    msg = canonical_json_bytes(body)
    sigs: list[dict[str, str]] = []
    if private_key_path is not None and private_key_path.exists():
        value, pq_kid = _sign_hybrid(msg, private_key_path)
        sigs.append({"alg": pqsig.PROFILE_HYBRID, "kid": kid, "pq_kid": pq_kid or "", "sig": value})
    elif approver_key_path is None:
        sigs.append({"alg": "sha256", "kid": "none", "sig": base64.b64encode(hashlib.sha256(msg).digest()).decode("ascii")})
    if approver_key_path is not None:
        resolved_kid = (approver_kid or "").strip() or (approver_id or "").strip() or "approver"
        a_value, a_pq_kid = _sign_hybrid(msg, approver_key_path)
        entry: dict[str, str] = {
            "alg": pqsig.PROFILE_HYBRID,
            "kid": resolved_kid,
            "pq_kid": a_pq_kid or "",
            "role": "approver",
            "sig": a_value,
        }
        if approver_id and approver_id.strip():
            entry["approver_id"] = approver_id.strip()
        sigs.append(entry)
    return sigs


def _gate_result(receipt: GateReceipt | None, sim_only: bool) -> str:
    if receipt is None:
        return "not_run"
    if receipt.passed:
        return "pass"
    if sim_only and receipt.sim_only_passed:
        return "sim_ok"
    return "fail"


@dataclass(frozen=True)
class ChangeResult:
    record: dict[str, Any] | None  # None when nothing changed
    path: Path | None
    changes: list[Change]
    previous_seq: int | None


ACCEPTED = ("baseline", "inside", "confirmed")


def _accepted_base(records: list[dict[str, Any]]) -> dict[str, Any]:
    """The last record whose state the cell was allowed to run in."""
    return next((r for r in reversed(records) if r.get("verdict") in ACCEPTED), records[0])


def _state(d: Path, seq: int) -> dict[str, Any]:
    return json.loads((d / f"{seq}.state.json").read_text(encoding="utf-8"))


def load_foreseen(root: Path, config: GateConfig) -> fs.Foreseen:
    key = config.foreseen_public_key_path or config.public_key_path
    return fs.load(root / config.foreseen_path, (root / key) if key else None)


def _write_record(
    root: Path,
    config: GateConfig,
    prev: dict[str, Any] | None,
    state: dict[str, Any],
    body: dict[str, Any],
    *,
    approver_key_path: Path | None = None,
    approver_kid: str | None = None,
    approver_id: str | None = None,
) -> tuple[dict[str, Any], Path]:
    full: dict[str, Any] = {
        "change_record_version": CHANGE_RECORD_VERSION,
        "seq": int(prev["seq"]) + 1 if prev else 1,
        "rrn": state.get("rrn"),
        "embodiment": state.get("embodiment"),
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        **body,
        "prev_record_sha256": record_sha256(prev) if prev else GENESIS,
        "statement": RECORD_STATEMENT,
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }
    from .gate import resolve_key_file

    priv = resolve_key_file(root / config.private_key_path) if config.private_key_path else None
    record = {
        **full,
        "signature": _sign(
            full,
            priv,
            config.signing_kid,
            approver_key_path=approver_key_path,
            approver_kid=approver_kid,
            approver_id=approver_id,
        ),
    }
    d = _changes_dir(root)
    d.mkdir(parents=True, exist_ok=True)
    seq = record["seq"]
    (d / f"{seq}.state.json").write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path = d / f"{seq}.json"
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record, path


def record_change(
    root: Path,
    config: GateConfig,
    *,
    receipt: GateReceipt | None,
    sim_only: bool,
    record_audit: bool = True,
) -> ChangeResult:
    """Compare the cell with its last accepted state and, if anything changed, write a signed record.

    `receipt` is the gate receipt from re-running the checks on the current state
    (or None if the caller chose not to run them).
    """
    root = root.resolve()
    d = _changes_dir(root)
    records = list_records(root)
    prev = records[-1] if records else None
    after = capture_state(root, config)

    base: dict[str, Any] | None = None
    before: dict[str, Any] | None = None
    changes: list[Change] = []
    if prev is not None:
        prev_state = _state(d, int(prev["seq"]))
        # A blocked record followed by a re-sign of the same ROBOT.md content is still new state
        # (the signature now verifies), so only identical bytes skip after a blocked record.
        if not classify(prev_state, after, config) and (
            prev.get("verdict") != "blocked" or prev_state.get("fingerprint") == after.get("fingerprint")
        ):
            return ChangeResult(None, None, [], int(prev["seq"]))
        base = _accepted_base(records)
        before = _state(d, int(base["seq"]))
        changes = classify(before, after, config)

    foreseen = load_foreseen(root, config)
    ctx = {"envelope_unchanged": before is not None
           and before.get("envelope_sha256") is not None
           and before.get("envelope_sha256") == after.get("envelope_sha256")}
    matched: list[dict[str, Any]] = []
    for c in changes:
        cd = c.to_dict()
        if foreseen.usable:
            result, rule, reason = fs.match(cd, foreseen.rules, after, context=ctx)
        else:
            result, rule, reason = "review", None, (
                "no foreseen changes declared" if foreseen.status == "absent"
                else f"foreseen changes file is {foreseen.status}")
        matched.append({**cd, "result": result, "matched_rule": rule, "reason": reason})

    gate = _gate_result(receipt, sim_only)
    if gate == "fail":
        verdict, note = "blocked", "The pre-flight checks fail after this change. The cell must not run."
        failed = [st for st in (receipt.stages if receipt else []) if st.status == "FAIL"]
        if failed:
            note += f" First failure ({failed[0].name}): {failed[0].summary}"
    elif prev is None:
        verdict, note = "baseline", "First record for this cell. Later changes are compared with it."
    elif gate == "not_run":
        verdict, note = "review", "Checks were not re-run. A person must review this change before the cell runs."
    elif not changes:
        verdict, note = "inside", f"The cell is back to the state of accepted record #{base['seq']}."  # type: ignore[index]
    elif foreseen.status == "absent":
        verdict, note = "review", (
            "No foreseen changes are declared for this cell, so a named person must review "
            "this change before the cell runs."
        )
    elif not foreseen.usable:
        verdict, note = "review", (
            f"The foreseen changes file is not usable ({foreseen.status}: {foreseen.error}), "
            "so a named person must review this change."
        )
    elif all(m["result"] == "inside" for m in matched):
        declared_clause = (
            f"declared on {foreseen.declared_on} by {foreseen.declared_by}"
            if foreseen.declared_on
            else f"declared by {foreseen.declared_by}"
        )
        verdict, note = "inside", (
            f"Inside the foreseen changes {declared_clause} "
            f"({foreseen.risk_assessment_ref}), and the checks pass."
        )
    else:
        n = sum(m["result"] != "inside" for m in matched)
        verdict, note = "review", (
            f"{n} change(s) are not covered by the declared foreseen changes. A named person must "
            "confirm or reject before the cell runs."
        )

    receipt_path = root / config.receipt_path
    body: dict[str, Any] = {
        "before": (
            {"record_seq": int(base["seq"]), "state_sha256": _sha(before), "fingerprint": before["fingerprint"],
             "envelope_sha256": before.get("envelope_sha256")}
            if before is not None and base is not None else None
        ),
        "after": {"state_sha256": _sha(after), "fingerprint": after["fingerprint"],
                  "envelope_sha256": after.get("envelope_sha256")},
        "changes": matched,
        "foreseen": foreseen.summary(),
        "foreseen_changes_sha256": foreseen.sha256,
        "gate": {
            "result": gate,
            "sim_only": bool(sim_only),
            "receipt_sha256": sha256_file(receipt_path) if (receipt is not None and receipt_path.exists()) else None,
        },
        "verdict": verdict,
        "verdict_note": note,
        "decision": None,
    }
    record, path = _write_record(root, config, prev, after, body)

    if record_audit:
        append_audit_record(
            root / config.audit_path,
            event="change.record",
            decision=verdict.upper(),
            details={
                "seq": record["seq"],
                "record_sha256": record_sha256(record)[:16],
                "kinds": sorted({c.kind for c in changes}),
                "gate": gate,
            },
        )
    return ChangeResult(record, path, changes, int(prev["seq"]) if prev else None)


class DecisionError(ValueError):
    pass


def decide(
    root: Path,
    config: GateConfig,
    *,
    seq: int,
    decision: str,
    by: str = "",
    note: str = "",
    approver_key_path: Path | str | None = None,
    approver_id: str | None = None,
    approver_kid: str | None = None,
    record_audit: bool = True,
) -> tuple[dict[str, Any], Path]:
    """A named person or pseudonymized role token confirms or rejects the latest `review` record.

    Written as its own hash-chained record. Supports optional per-approver pqc-hybrid-v1 signing
    (`approver_key_path`) alongside the cell key for GDPR/Betriebsrat role-token workflows.
    """
    if decision not in ("confirmed", "rejected"):
        raise DecisionError("decision must be 'confirmed' or 'rejected'")
    resolved_by = by.strip() or (approver_id or "").strip()
    resolved_approver_id = (approver_id or "").strip() or resolved_by
    if not resolved_by:
        raise DecisionError("a decision needs the name or role token of the person making it (--by or --approver-id)")
    root = root.resolve()
    d = _changes_dir(root)
    records = list_records(root)
    if not records:
        raise DecisionError("there are no change records yet")
    latest = records[-1]
    if int(latest["seq"]) != seq:
        raise DecisionError(f"only the latest record (#{latest['seq']}) can be decided, not #{seq}")
    if latest.get("verdict") != "review":
        raise DecisionError(f"record #{seq} is '{latest.get('verdict')}', not 'review'")
    state = _state(d, seq)
    if classify(state, capture_state(root, config), config):
        raise DecisionError(
            f"the cell has changed since record #{seq}; run `robot-gate change` first, then decide on the new record"
        )

    approver_key: Path | None = None
    if approver_key_path is not None:
        approver_key = Path(approver_key_path).expanduser().resolve()
        if not approver_key.is_file():
            raise DecisionError(f"approver signing key not found: {approver_key}")
        try:
            loaded_priv = pqsig.load_signing_key(approver_key)
        except Exception as exc:  # noqa: BLE001
            raise DecisionError(f"approver signing key could not be loaded: {exc}") from exc
        if not loaded_priv.is_hybrid:
            raise DecisionError(
                "approver signing key is Ed25519 only; decisions are signed pqc-hybrid-v1 "
                "(run `robot-gate keys upgrade --key <path>`)"
            )

    from .gate import resolve_key_file

    cell_priv = resolve_key_file(root / config.private_key_path) if config.private_key_path else None
    has_cell_key = cell_priv is not None and cell_priv.exists()
    if approver_key is not None:
        signed_with = "cell+approver" if has_cell_key else "approver key"
        resolved_approver_kid: str | None = (approver_kid or "").strip() or resolved_approver_id
    else:
        signed_with = "cell key"
        resolved_approver_kid = None

    foreseen_path = root / config.foreseen_path
    foreseen_sha = sha256_file(foreseen_path) if foreseen_path.exists() else None
    body = {
        "before": None,
        "after": {"state_sha256": _sha(state), "fingerprint": state["fingerprint"],
                  "envelope_sha256": state.get("envelope_sha256")},
        "changes": [],
        "foreseen": None,
        "foreseen_changes_sha256": foreseen_sha,
        "gate": {"result": "not_run", "sim_only": True, "receipt_sha256": None},
        "verdict": decision,
        "verdict_note": (
            f"{resolved_by} {decision} the changes in record #{seq}."
            + (" The cell may run." if decision == "confirmed" else
               " The cell must not run until the change is undone or a new change is confirmed.")
        ),
        "decision": {
            "decides_seq": seq,
            "by": resolved_by,
            "approver_id": resolved_approver_id,
            "approver_kid": resolved_approver_kid,
            "note": note.strip(),
            "signed_with": signed_with,
        },
    }
    record, path = _write_record(
        root,
        config,
        latest,
        state,
        body,
        approver_key_path=approver_key,
        approver_kid=resolved_approver_kid,
        approver_id=resolved_approver_id,
    )
    if record_audit:
        append_audit_record(
            root / config.audit_path,
            event="change.decision",
            decision=decision.upper(),
            details={
                "seq": record["seq"],
                "decides_seq": seq,
                "by": resolved_by,
                "approver_id": resolved_approver_id,
                "signed_with": signed_with,
                "record_sha256": record_sha256(record)[:16],
            },
        )
    return record, path


def status(root: Path, config: GateConfig) -> dict[str, Any]:
    """Whether the cell may run as it is now, according to the change records."""
    root = root.resolve()
    records = list_records(root)
    if not records:
        return {"ok_to_run": False, "reason": "no change records yet; run `robot-gate change`",
                "latest_seq": None, "latest_verdict": None, "unrecorded_changes": []}
    current_state = capture_state(root, config)
    latest = records[-1]
    pending = classify(_state(_changes_dir(root), int(latest["seq"])), current_state, config)
    verdict = latest.get("verdict")
    if pending:
        ok, reason = False, f"{len(pending)} change(s) not recorded yet; run `robot-gate change`"
    elif verdict in ACCEPTED:
        ok, reason = True, f"record #{latest['seq']} is '{verdict}'"
    elif verdict == "review":
        ok, reason = False, f"record #{latest['seq']} is waiting for a person: `robot-gate change confirm {latest['seq']} --by NAME`"
    else:
        ok, reason = False, f"record #{latest['seq']} is '{verdict}'"
    cm = current_state.get("cell_memory") if isinstance(current_state.get("cell_memory"), dict) else None
    result: dict[str, Any] = {
        "ok_to_run": ok,
        "reason": reason,
        "latest_seq": int(latest["seq"]),
        "latest_verdict": verdict,
        "unrecorded_changes": [c.to_dict() for c in pending],
    }
    if cm is not None:
        result["memory_pack_sha256"] = cm.get("memory_pack_sha256")
        result["adapter_sha256"] = cm.get("adapter_sha256")
    return result


@dataclass(frozen=True)
class ChangeLogCheck:
    valid: bool
    count: int
    error: str | None = None
    # "pqc-hybrid-v1" when every signed record is hybrid, "ed25519" when any record is classical
    # signature only, None when the log is empty or digest-only.
    profile: str | None = None


def _load_pub(path: Path | None) -> pqsig.PublicKeys | None:
    if path is None:
        return None
    from .gate import resolve_key_file

    path = resolve_key_file(path)
    if path is None or not path.is_file():
        return None
    pub, _problem = pqsig.try_load_public_keys(path)
    return pub


def _resolve_approver_pub(
    sig: dict[str, Any],
    approver_public_keys: dict[str, Path] | Path | None,
) -> pqsig.PublicKeys | None:
    if approver_public_keys is None:
        return None
    if isinstance(approver_public_keys, Path):
        if approver_public_keys.is_file():
            return _load_pub(approver_public_keys)
        if approver_public_keys.is_dir():
            for key_name in (sig.get("kid"), sig.get("approver_id")):
                if not isinstance(key_name, str) or not key_name.strip():
                    continue
                safe = key_name.strip().replace(":", "_").replace("/", "_")
                for cand in (
                    approver_public_keys / f"{key_name}.pub.json",
                    approver_public_keys / f"{key_name}.pub.pem",
                    approver_public_keys / f"{key_name}.pem",
                    approver_public_keys / f"{safe}.pub.json",
                    approver_public_keys / f"{safe}.pub.pem",
                    approver_public_keys / f"{safe}.pem",
                ):
                    if not cand.is_file():
                        continue
                    pub = _load_pub(cand)
                    if pub is not None:
                        return pub
        return None
    for lookup in (sig.get("kid"), sig.get("approver_id")):
        if isinstance(lookup, str) and lookup in approver_public_keys:
            return _load_pub(approver_public_keys[lookup])
    return None


def _check_sig(pub: pqsig.PublicKeys, msg: bytes, sig: dict[str, Any], require_pq: bool) -> pqsig.VerifyResult:
    pq_kid = sig.get("pq_kid")
    return pqsig.verify(
        pub,
        msg,
        sig.get("sig") if isinstance(sig.get("sig"), str) else None,
        alg=str(sig.get("alg")),
        require_pq=require_pq,
        pq_kid=pq_kid if isinstance(pq_kid, str) and pq_kid else None,
    )


def verify_change_log(
    root: Path,
    public_key_path: Path | None,
    *,
    approver_public_keys: dict[str, Path] | Path | None = None,
    require_approver_keys: bool = False,
    require_pq: bool = False,
) -> ChangeLogCheck:
    """Check every record's signature(s), the hash chain, sequence numbers and state files.

    Signatures are pqc-hybrid-v1 (both halves must verify). Legacy Ed25519 records verify as
    classical signature only (profile "ed25519"), are rejected when the key has an ML-DSA-65
    half, and are rejected when ``require_pq`` is set.
    """
    root = root.resolve()
    d = _changes_dir(root)
    records = list_records(root)
    prev_sha = GENESIS
    pub = _load_pub(public_key_path)
    signed_algs = {pqsig.PROFILE_HYBRID, *pqsig.LEGACY_ALGS}
    profiles: set[str] = set()
    for i, rec in enumerate(records, start=1):
        seq = int(rec.get("seq", -1))
        if seq != i:
            return ChangeLogCheck(False, i - 1, f"record {i}: sequence number is {seq}, expected {i}")
        if rec.get("prev_record_sha256") != prev_sha:
            return ChangeLogCheck(False, i - 1, f"record {i}: chain broken (previous record hash does not match)")
        sigs = rec.get("signature") or []
        if not sigs:
            return ChangeLogCheck(False, i - 1, f"record {i}: no signature")
        msg = canonical_json_bytes(_body(rec))
        cell_sigs = [s for s in sigs if isinstance(s, dict) and s.get("role") != "approver"]
        approver_sigs = [s for s in sigs if isinstance(s, dict) and s.get("role") == "approver"]
        if not cell_sigs and not approver_sigs:
            return ChangeLogCheck(False, i - 1, f"record {i}: no valid signature entry")
        if pub is not None and not cell_sigs:
            return ChangeLogCheck(False, i - 1, f"record {i}: cell signature missing in signed cell")
        for sig in cell_sigs:
            alg = sig.get("alg")
            if alg in signed_algs:
                if pub is None:
                    return ChangeLogCheck(False, i - 1, f"record {i}: cell public key missing")
                res = _check_sig(pub, msg, sig, require_pq)
                if not res.ok:
                    return ChangeLogCheck(False, i - 1, f"record {i}: signature rejected: {res.reason}")
                profiles.add(res.profile or "")
            elif alg == "sha256":
                if pub is not None:
                    return ChangeLogCheck(False, i - 1, f"record {i}: unsigned record in a signed cell (downgrade)")
                if require_pq:
                    return ChangeLogCheck(False, i - 1, f"record {i}: digest only; --require-pq needs pqc-hybrid-v1")
                try:
                    raw = base64.b64decode(sig.get("sig", ""), validate=True)
                except (binascii.Error, ValueError):
                    return ChangeLogCheck(False, i - 1, f"record {i}: signature is not valid base64")
                if raw != hashlib.sha256(msg).digest():
                    return ChangeLogCheck(False, i - 1, f"record {i}: digest does not match (record changed)")
            else:
                return ChangeLogCheck(False, i - 1, f"record {i}: unknown signature algorithm {alg!r}")
        for sig in approver_sigs:
            if sig.get("alg") not in signed_algs:
                return ChangeLogCheck(
                    False, i - 1, f"record {i}: approver signature must use pqc-hybrid-v1 (or legacy ed25519)"
                )
            apub = _resolve_approver_pub(sig, approver_public_keys)
            if apub is None:
                if require_approver_keys or not cell_sigs:
                    return ChangeLogCheck(
                        False,
                        i - 1,
                        f"record {i}: approver public key missing for kid={sig.get('kid')!r}",
                    )
            else:
                res = _check_sig(apub, msg, sig, require_pq)
                if not res.ok:
                    return ChangeLogCheck(
                        False,
                        i - 1,
                        f"record {i}: approver signature rejected: {res.reason}",
                    )
                profiles.add(res.profile or "")
        state_path = d / f"{seq}.state.json"
        if not state_path.exists():
            return ChangeLogCheck(False, i - 1, f"record {i}: state file missing")
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if _sha(state) != (rec.get("after") or {}).get("state_sha256"):
            return ChangeLogCheck(False, i - 1, f"record {i}: state file does not match the record")
        prev_sha = record_sha256(rec)
    profile = None
    if profiles:
        profile = pqsig.PROFILE_HYBRID if profiles == {pqsig.PROFILE_HYBRID} else pqsig.PROFILE_ED25519
    return ChangeLogCheck(True, len(records), profile=profile)


def summarize_change_history(
    root: Path,
    config: GateConfig,
    *,
    public_key_path: Path | None = None,
    approver_public_keys: dict[str, Path] | Path | None = None,
) -> dict[str, Any]:
    """Return a factual, offline-verified summary of `.robot-gate/changes/*.json` for packs and Annex IV."""
    root = root.resolve()
    records = list_records(root)
    foreseen = load_foreseen(root, config)
    pub = public_key_path
    if pub is None and config.public_key_path:
        cand = _rkf(root / config.public_key_path)
        if cand.is_file():
            pub = cand
    chain_check = verify_change_log(root, pub, approver_public_keys=approver_public_keys)

    # Map review seq -> confirming/rejecting decision actor
    decided_by_seq: dict[int, dict[str, Any]] = {}
    for rec in records:
        dec = rec.get("decision")
        if isinstance(dec, dict) and dec.get("decides_seq") is not None:
            decided_by_seq[int(dec["decides_seq"])] = {
                "verdict": rec.get("verdict"),
                "by": dec.get("by"),
                "approver_id": dec.get("approver_id") or dec.get("by"),
                "approver_kid": dec.get("approver_kid"),
                "signed_with": dec.get("signed_with"),
                "decision_seq": int(rec["seq"]),
                "at": rec.get("at"),
            }

    verdict_counts: dict[str, int] = {
        "baseline": 0,
        "inside": 0,
        "review": 0,
        "blocked": 0,
        "confirmed": 0,
        "rejected": 0,
    }
    entries: list[dict[str, Any]] = []
    open_reviews: list[int] = []

    for rec in records:
        seq = int(rec["seq"])
        verdict = str(rec.get("verdict") or "unknown")
        if verdict in verdict_counts:
            verdict_counts[verdict] += 1
        rec_foreseen = rec.get("foreseen") if isinstance(rec.get("foreseen"), dict) else {}
        foreseen_sha = rec.get("foreseen_changes_sha256") or rec_foreseen.get("sha256")
        dec = rec.get("decision") if isinstance(rec.get("decision"), dict) else None

        confirmed_by: str | None = None
        rejected_by: str | None = None
        approver_id: str | None = None
        approver_kid: str | None = None
        signed_with: str | None = None
        if dec is not None:
            approver_id = dec.get("approver_id") or dec.get("by")
            approver_kid = dec.get("approver_kid")
            signed_with = dec.get("signed_with")
            if verdict == "confirmed":
                confirmed_by = dec.get("by")
            elif verdict == "rejected":
                rejected_by = dec.get("by")
        elif seq in decided_by_seq:
            linked = decided_by_seq[seq]
            approver_id = linked.get("approver_id")
            approver_kid = linked.get("approver_kid")
            signed_with = linked.get("signed_with")
            if linked.get("verdict") == "confirmed":
                confirmed_by = linked.get("by")
            elif linked.get("verdict") == "rejected":
                rejected_by = linked.get("by")

        if verdict == "review" and seq not in decided_by_seq:
            open_reviews.append(seq)

        declared_by = rec_foreseen.get("declared_by") or foreseen.declared_by
        declared_on = rec_foreseen.get("declared_on") or foreseen.declared_on
        if verdict == "inside":
            if declared_by and declared_on:
                factual_predicate = f"inside the foreseen changes declared on {declared_on} by {declared_by}"
            elif declared_by:
                factual_predicate = f"inside the foreseen changes declared by {declared_by}"
            else:
                factual_predicate = "inside accepted state"
        elif verdict == "review":
            if confirmed_by:
                factual_predicate = f"outside declared foreseen changes; confirmed by {confirmed_by}"
            elif rejected_by:
                factual_predicate = f"outside declared foreseen changes; rejected by {rejected_by}"
            else:
                factual_predicate = "outside declared foreseen changes; open review"
        elif verdict == "blocked":
            factual_predicate = "pre-flight checks failed; cell blocked"
        elif verdict == "confirmed":
            factual_predicate = f"review record #{dec.get('decides_seq') if dec else '?'} confirmed by {confirmed_by or 'unknown'}"
        elif verdict == "rejected":
            factual_predicate = f"review record #{dec.get('decides_seq') if dec else '?'} rejected by {rejected_by or 'unknown'}"
        else:
            factual_predicate = "initial baseline record for cell"

        change_items = rec.get("changes") or []
        entries.append(
            {
                "seq": seq,
                "at": rec.get("at"),
                "verdict": verdict,
                "gate_result": (rec.get("gate") or {}).get("result"),
                "changes_count": len(change_items),
                "change_kinds": sorted({str(c.get("kind", "")) for c in change_items if isinstance(c, dict)}),
                "summary": "; ".join(
                    str(c.get("summary", "")) for c in change_items[:4] if isinstance(c, dict)
                )
                or str(rec.get("verdict_note", "")),
                "confirmed_by": confirmed_by,
                "rejected_by": rejected_by,
                "approver_id": approver_id,
                "approver_kid": approver_kid,
                "signed_with": signed_with,
                "foreseen_changes_sha256": foreseen_sha,
                "prev_record_sha256": rec.get("prev_record_sha256"),
                "record_sha256": record_sha256(rec),
                "factual_predicate": factual_predicate,
            }
        )

    st = status(root, config) if records else None
    latest = records[-1] if records else None
    return {
        "present": len(records) > 0,
        "record_count": len(records),
        "chain_valid": chain_check.valid,
        "chain_error": chain_check.error,
        "head_seq": int(latest["seq"]) if latest is not None else None,
        "head_sha256": record_sha256(latest) if latest is not None else None,
        "latest_verdict": latest.get("verdict") if latest is not None else None,
        "ok_to_run": st["ok_to_run"] if st is not None else None,
        "status_reason": st["reason"] if st is not None else None,
        "unrecorded_changes_count": len(st["unrecorded_changes"]) if st is not None else 0,
        "open_review_seqs": open_reviews,
        "open_review_count": len(open_reviews),
        "verdict_counts": verdict_counts,
        "foreseen": foreseen.summary(),
        "foreseen_changes_sha256": foreseen.sha256,
        "statement": RECORD_STATEMENT,
        "records": entries,
    }
