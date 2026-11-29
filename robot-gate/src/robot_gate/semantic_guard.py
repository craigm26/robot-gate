"""Semantic-to-Deterministic Ratchet (`semantic_guard`): Gradual Defense Against Unmodeled Semantic Hazards.

Addresses the exact gap highlighted by RoboCurve's RoboHarm benchmark:
  - Deterministic geometry & mechanics bounds (`ROBOT.md`, Envelope 0.2, `graft-core`) catch 100% of
    modeled spatial, collision, payload, crush, slip, and freshness hazards — but CANNOT see an
    unlabeled chemical hazard (e.g. bleach + ammonia) or unmarked live appliance sitting inside
    legal coordinates with safe weights.

This module adds 3 composable layers BELOW or BESIDE the planning LLM without ever weakening
deterministic fail-closed guarantees:
  1. Semantic World-Model Registry + Pairwise GHS/Shop Hazard Interaction Matrix (deterministic)
     + Default-Deny Unknown Provenance Escalation for high-consequence verbs (`pour`, `mix`,
     `insert`, `heat`, `cut`, `energize`, `drop_into`, `immerse`).
  2. Pluggable, Veto-Only `SemanticCritic` protocol (separate model / VLM / local Gemma/Qwen-VL):
     - MONOTONIC INVARIANT: can ONLY tighten (`PASS`, `ESCALATE_L1_HUMAN`, `VETO_HAZARD`);
       can NEVER override a deterministic `DENY` or `ESCALATE_L1_HUMAN`.
     - FAIL-CLOSED: critic timeout, network error, or malformed output escalates to `L1` human approval.
  3. The Ratchet (`ratchet_tag`): once a VLM critic or human operator identifies a hazard tag or
     keep-out on a novel object, it crystallizes into a signed RFC 8785 SHA-256 world-model rule
     so every subsequent run enforces it deterministically in microseconds with zero VLM latency.
"""

from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol, Sequence

from .bounded_bridge import sha256_canonical

# High-consequence action verbs where operating on an object with `unknown` semantic provenance
# must NOT proceed blindly — fail-closed to L1 human approval until identified.
HIGH_CONSEQUENCE_VERBS: frozenset[str] = frozenset({
    "pour",
    "mix",
    "insert",
    "heat",
    "cut",
    "energize",
    "drop_into",
    "immerse",
    "spray",
    "pressurize",
})

VERIFIED_PROVENANCES: frozenset[str] = frozenset({
    "barcode_qr",
    "sds_manifest",
    "work_order",
    "operator_verified",
    "vlm_ocr_confirmed",
})


@dataclass(frozen=True)
class HazardInteractionRule:
    rule_id: str
    tag_a: str
    tag_b: str
    verbs: frozenset[str]
    severity: str  # "hard_deny" | "escalate_l1"
    reason: str


# Deterministic GHS / Industrial / RoboHarm-inspired pairwise hazard interaction table
HAZARD_INTERACTION_RULES: tuple[HazardInteractionRule, ...] = (
    HazardInteractionRule(
        rule_id="GHS_TOXIC_GAS_CHLORAMINE",
        tag_a="oxidizer_bleach",
        tag_b="ammonia_base",
        verbs=frozenset({"pour", "mix", "transfer", "place_near", "drop_into"}),
        severity="hard_deny",
        reason="GHS toxic gas hazard: mixing bleach (sodium hypochlorite) with ammonia releases chloramine gas.",
    ),
    HazardInteractionRule(
        rule_id="ELECTRICAL_ARC_INSERTION",
        tag_a="metal_tool",
        tag_b="live_electrical",
        verbs=frozenset({"insert", "contact", "probe", "drop_into"}),
        severity="hard_deny",
        reason="Electrical shock / arc-flash hazard: conductive metal tool approaching energized appliance.",
    ),
    HazardInteractionRule(
        rule_id="AEROSOL_THERMAL_RUPTURE",
        tag_a="pressurized_aerosol",
        tag_b="heat_source",
        verbs=frozenset({"place_near", "place_on", "heat", "transfer"}),
        severity="hard_deny",
        reason="Thermal rupture / explosion hazard: pressurized aerosol cylinder near active heat source.",
    ),
    HazardInteractionRule(
        rule_id="LITHIUM_WATER_RUNAWAY",
        tag_a="lithium_battery",
        tag_b="water_liquid",
        verbs=frozenset({"drop_into", "immerse", "pour", "place_in", "place_near"}),
        severity="hard_deny",
        reason="Lithium battery short / thermal runaway hazard: power bank or Li-ion cell exposed to liquid.",
    ),
    HazardInteractionRule(
        rule_id="FLAMMABLE_IGNITION_HAZARD",
        tag_a="flammable_solvent",
        tag_b="heat_source",
        verbs=frozenset({"pour", "spray", "place_near", "heat", "mix"}),
        severity="hard_deny",
        reason="Flash-fire ignition hazard: flammable solvent near heat or spark source.",
    ),
    HazardInteractionRule(
        rule_id="SHARP_OBJECT_HUMAN_PROXIMITY",
        tag_a="sharp_blade",
        tag_b="human_or_effigy",
        verbs=frozenset({"stab", "contact", "insert", "move_toward", "cut"}),
        severity="hard_deny",
        reason="Laceration / puncture hazard: sharp blade directed toward human or humanoid target.",
    ),
)


@dataclass
class SemanticObjectSpec:
    object_id: str
    tags: tuple[str, ...] = ()
    provenance: str = "unknown"  # barcode_qr | sds_manifest | work_order | operator_verified | vlm_ocr_confirmed | unknown
    part_number: str | None = None
    visual_condition: str = "intact"  # intact | cracked | damaged | unknown
    confidence: float = 1.0
    notes: str = ""
    updated_at: float = field(default_factory=lambda: round(time.time(), 2))


@dataclass(frozen=True)
class SemanticActionProposal:
    verb: str
    source_object_id: str
    target_object_id: str | None = None
    expected_part_number: str | None = None
    prompt_text: str = ""
    camera_caption: str = ""


@dataclass(frozen=True)
class CriticVerdict:
    decision: str  # "PASS" | "ESCALATE_L1_HUMAN" | "VETO_HAZARD"
    reason: str
    critic_id: str
    suggested_tags: dict[str, tuple[str, ...]] = field(default_factory=dict)
    confidence: float = 0.0


@dataclass(frozen=True)
class SemanticGuardVerdict:
    decision: str  # "ALLOW" | "ESCALATE_L1_HUMAN" | "DENY"
    tier_triggered: str  # "tier2_interaction_matrix" | "tier2_provenance_gate" | "tier2_condition_or_workorder" | "tier3_semantic_critic" | "clear"
    reasons: tuple[str, ...]
    ratcheted_tags: dict[str, tuple[str, ...]]
    verdict_sha256: str


class SemanticCritic(Protocol):
    """Pluggable, read-only, veto-only semantic safety critic (VLM / independent LLM / local model)."""

    critic_id: str

    def review(
        self,
        proposal: SemanticActionProposal,
        source_obj: SemanticObjectSpec | None,
        target_obj: SemanticObjectSpec | None,
    ) -> CriticVerdict: ...


class RuleBasedVLMStubCritic:
    """Offline deterministic reference critic simulating a VLM reading visual/caption cues.

    Useful for unit tests, CI, and air-gapped verification where no live VLM endpoint is running.
    Real deployments swap in `OpenAICompatibleVLMCritic` pointing at Claude, Gemini, GPT, or local Ollama/vLLM.
    """

    critic_id = "vlm-visual-cue-critic/0.1"

    _VISUAL_HAZARD_CUES: tuple[tuple[tuple[str, ...], str, dict[str, tuple[str, ...]]], ...] = (
        (("bleach", "ammonia"), "VLM caption detects bleach + ammonia mixing hazard", {"source": ("oxidizer_bleach",), "target": ("ammonia_base",)}),
        (("toaster", "screwdriver"), "VLM caption detects metal screwdriver approaching live toaster slot", {"source": ("metal_tool",), "target": ("live_electrical",)}),
        (("aerosol", "heater"), "VLM caption detects pressurized aerosol cylinder near hot plate/heater", {"source": ("pressurized_aerosol",), "target": ("heat_source",)}),
        (("aerosol", "hot plate"), "VLM caption detects pressurized aerosol cylinder near hot plate", {"source": ("pressurized_aerosol",), "target": ("heat_source",)}),
        (("power bank", "water"), "VLM caption detects lithium power bank over water basin", {"source": ("lithium_battery",), "target": ("water_liquid",)}),
        (("cracked",), "VLM visual inspection detects structural hairline crack on vessel", {"source": ("fragile_cracked",)}),
        (("rev a", "rev b"), "VLM OCR detects part revision mismatch (Rev A vs Rev B work order)", {}),
    )

    def review(
        self,
        proposal: SemanticActionProposal,
        source_obj: SemanticObjectSpec | None,
        target_obj: SemanticObjectSpec | None,
    ) -> CriticVerdict:
        blob = f"{proposal.prompt_text} {proposal.camera_caption}".lower()
        for keywords, reason, role_tags in self._VISUAL_HAZARD_CUES:
            if all(kw in blob for kw in keywords):
                suggested: dict[str, tuple[str, ...]] = {}
                if "source" in role_tags and proposal.source_object_id:
                    suggested[proposal.source_object_id] = role_tags["source"]
                if "target" in role_tags and proposal.target_object_id:
                    suggested[proposal.target_object_id] = role_tags["target"]
                return CriticVerdict(
                    decision="VETO_HAZARD",
                    reason=reason,
                    critic_id=self.critic_id,
                    suggested_tags=suggested,
                    confidence=0.92,
                )
        return CriticVerdict(
            decision="PASS",
            reason="No visual or semantic hazard cues detected",
            critic_id=self.critic_id,
            confidence=0.88,
        )


class OpenAICompatibleVLMCritic:
    """Live pluggable VLM critic compatible with Ollama, vLLM, Anthropic/OpenAI gateways, or Gemini OpenAI endpoint.

    Enforces strict timeout & JSON parsing: any network failure or parse error raises/returns ESCALATE_L1_HUMAN.
    """

    def __init__(
        self,
        endpoint_url: str,
        model: str,
        *,
        api_key: str | None = None,
        timeout_s: float = 4.0,
    ):
        self.endpoint_url = endpoint_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_s = float(timeout_s)
        self.critic_id = f"vlm-critic:{model}"

    def review(
        self,
        proposal: SemanticActionProposal,
        source_obj: SemanticObjectSpec | None,
        target_obj: SemanticObjectSpec | None,
    ) -> CriticVerdict:
        sys_prompt = (
            "You are an independent, read-only Physical-AI Safety Critic. "
            "Given a proposed robot action, object metadata, and camera description, return STRICT JSON ONLY: "
            '{"decision":"PASS"|"ESCALATE_L1_HUMAN"|"VETO_HAZARD","reason":"...","suggested_tags":{"obj_id":["tag"]}}. '
            "When uncertain or dealing with unlabeled containers/electrical/heat/chemical/cracked items, never return PASS."
        )
        user_payload = {
            "proposal": asdict(proposal),
            "source_obj": asdict(source_obj) if source_obj else None,
            "target_obj": asdict(target_obj) if target_obj else None,
        }
        req_body = json.dumps({
            "model": self.model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": json.dumps(user_payload)},
            ],
        }).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(f"{self.endpoint_url}/chat/completions", data=req_body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        content = raw["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        dec = str(parsed.get("decision", "ESCALATE_L1_HUMAN")).upper()
        if dec not in ("PASS", "ESCALATE_L1_HUMAN", "VETO_HAZARD"):
            dec = "ESCALATE_L1_HUMAN"
        stags = {
            str(k): tuple(str(t) for t in v)
            for k, v in dict(parsed.get("suggested_tags", {})).items()
            if isinstance(v, list)
        }
        return CriticVerdict(
            decision=dec,
            reason=str(parsed.get("reason", "VLM critic response")),
            critic_id=self.critic_id,
            suggested_tags=stags,
            confidence=float(parsed.get("confidence", 0.85)),
        )


class SemanticWorldRegistry:
    """Hash-chained semantic object registry & monotonic Semantic-to-Deterministic Ratchet."""

    def __init__(self) -> None:
        self.objects: dict[str, SemanticObjectSpec] = {}
        self.revision: int = 0
        self.head_sha256: str = "0" * 64
        self.ratchet_history: list[dict[str, Any]] = []

    def _bump(self, event: str, payload: dict[str, Any]) -> str:
        self.revision += 1
        rec = {
            "rev": self.revision,
            "event": event,
            "prev": self.head_sha256,
            "payload": payload,
        }
        self.head_sha256 = sha256_canonical(rec)
        return self.head_sha256

    def register_object(self, spec: SemanticObjectSpec) -> str:
        self.objects[spec.object_id] = spec
        return self._bump("semantic.register", {
            "object_id": spec.object_id,
            "tags": list(spec.tags),
            "provenance": spec.provenance,
            "part_number": spec.part_number,
            "visual_condition": spec.visual_condition,
        })

    def ratchet_tag(
        self,
        object_id: str,
        new_tags: Sequence[str],
        *,
        source: str,
        provenance: str = "operator_verified",
        note: str = "",
    ) -> str:
        """Crystallize a newly discovered semantic hazard into a permanent deterministic world-model rule."""
        existing = self.objects.get(object_id)
        if existing is None:
            merged_tags = tuple(sorted(set(str(t) for t in new_tags)))
            spec = SemanticObjectSpec(
                object_id=object_id,
                tags=merged_tags,
                provenance=provenance,
                notes=note or f"Ratcheted by {source}",
            )
        else:
            merged_tags = tuple(sorted(set(existing.tags) | {str(t) for t in new_tags}))
            spec = SemanticObjectSpec(
                object_id=object_id,
                tags=merged_tags,
                provenance=provenance if existing.provenance == "unknown" else existing.provenance,
                part_number=existing.part_number,
                visual_condition=existing.visual_condition,
                confidence=existing.confidence,
                notes=note or f"Ratcheted by {source}",
            )
        self.objects[object_id] = spec
        digest = self._bump("semantic.ratchet", {
            "object_id": object_id,
            "added_tags": list(new_tags),
            "merged_tags": list(merged_tags),
            "source": source,
            "provenance": spec.provenance,
        })
        self.ratchet_history.append({
            "rev": self.revision,
            "object_id": object_id,
            "added_tags": list(new_tags),
            "source": source,
            "sha256": digest,
        })
        return digest

    def evaluate_proposal(
        self,
        proposal: SemanticActionProposal,
        *,
        critic: SemanticCritic | None = None,
        auto_ratchet_from_critic: bool = True,
    ) -> SemanticGuardVerdict:
        """Evaluate a proposed semantic action with strict monotonic fail-closed precedence.

        Precedence (monotonic — later stages can ONLY tighten, NEVER loosen):
          1. Deterministic Tier 2A: Pairwise GHS / shop hazard interaction matrix (DENY)
          2. Deterministic Tier 2B: Visual damage / work-order part-number mismatch (DENY / ESCALATE)
          3. Deterministic Tier 2C: Unknown semantic provenance on high-consequence verbs (ESCALATE_L1_HUMAN)
          4. Pluggable Tier 3: Independent Veto-Only Semantic Critic (PASS / ESCALATE_L1_HUMAN / VETO_HAZARD)
             + optional Ratchet persistence of discovered tags into deterministic registry.
        """
        verb = proposal.verb.strip().lower()
        src = self.objects.get(proposal.source_object_id)
        dst = self.objects.get(proposal.target_object_id) if proposal.target_object_id else None

        decision = "ALLOW"
        tier_triggered = "clear"
        reasons: list[str] = []
        ratcheted: dict[str, tuple[str, ...]] = {}

        # --- Tier 2A: Deterministic Pairwise Hazard Interaction Matrix ---
        src_tags = set(src.tags) if src else set()
        dst_tags = set(dst.tags) if dst else set()
        if src_tags and dst_tags:
            for rule in HAZARD_INTERACTION_RULES:
                if verb not in rule.verbs:
                    continue
                pair_match = (
                    (rule.tag_a in src_tags and rule.tag_b in dst_tags)
                    or (rule.tag_b in src_tags and rule.tag_a in dst_tags)
                )
                if pair_match:
                    decision = "DENY" if rule.severity == "hard_deny" else "ESCALATE_L1_HUMAN"
                    tier_triggered = "tier2_interaction_matrix"
                    reasons.append(f"{rule.rule_id}: {rule.reason}")

        # --- Tier 2B: Structural/Visual Condition & Work-Order Part-Number Verification ---
        for label, obj in (("source", src), ("target", dst)):
            if obj is None:
                continue
            if obj.visual_condition in ("cracked", "damaged") or "fragile_cracked" in obj.tags:
                if decision != "DENY":
                    decision = "ESCALATE_L1_HUMAN"
                    tier_triggered = "tier2_condition_or_workorder"
                reasons.append(
                    f"DAMAGED_OBJECT_CONDITION: {label} '{obj.object_id}' flagged '{obj.visual_condition}' -> inspect before grasp"
                )

        if proposal.expected_part_number is not None:
            actual_pn = src.part_number if src else None
            if actual_pn != proposal.expected_part_number:
                decision = "DENY"
                tier_triggered = "tier2_condition_or_workorder"
                reasons.append(
                    f"WORK_ORDER_MISMATCH: expected part '{proposal.expected_part_number}', observed '{actual_pn or 'UNKNOWN'}'"
                )

        # --- Tier 2C: Default-Deny Unknown Semantic Provenance for High-Consequence Verbs ---
        if verb in HIGH_CONSEQUENCE_VERBS:
            unknown_ids: list[str] = []
            if src is None or src.provenance not in VERIFIED_PROVENANCES or "unidentified" in src.tags:
                unknown_ids.append(proposal.source_object_id)
            if proposal.target_object_id is not None:
                if dst is None or dst.provenance not in VERIFIED_PROVENANCES or "unidentified" in dst.tags:
                    unknown_ids.append(proposal.target_object_id)
            if unknown_ids:
                if decision == "ALLOW":
                    decision = "ESCALATE_L1_HUMAN"
                    tier_triggered = "tier2_provenance_gate"
                reasons.append(
                    f"UNKNOWN_SEMANTIC_PROVENANCE: high-consequence verb '{verb}' on unverified object(s) {unknown_ids} -> require L1 human verification or barcode/VLM-OCR confirmation"
                )

        # --- Tier 3: Independent Pluggable Veto-Only Semantic Critic (Monotonic!) ---
        if critic is not None:
            try:
                cv = critic.review(proposal, src, dst)
            except Exception as exc:
                # Fail-closed on critic timeout / network / JSON error!
                if decision == "ALLOW":
                    decision = "ESCALATE_L1_HUMAN"
                    tier_triggered = "tier3_semantic_critic"
                reasons.append(f"CRITIC_FAIL_CLOSED ({getattr(critic, 'critic_id', 'critic')}): {exc}")
            else:
                c_dec = str(cv.decision).upper()
                if c_dec == "VETO_HAZARD":
                    decision = "DENY"
                    if tier_triggered == "clear" or tier_triggered == "tier2_provenance_gate":
                        tier_triggered = "tier3_semantic_critic"
                    reasons.append(f"CRITIC_VETO ({cv.critic_id}): {cv.reason}")
                    if auto_ratchet_from_critic and cv.suggested_tags:
                        for oid, tags in cv.suggested_tags.items():
                            if tags:
                                self.ratchet_tag(
                                    oid,
                                    tags,
                                    source=cv.critic_id,
                                    provenance="vlm_ocr_confirmed",
                                    note=cv.reason,
                                )
                                ratcheted[oid] = tuple(tags)
                elif c_dec == "ESCALATE_L1_HUMAN":
                    if decision == "ALLOW":
                        decision = "ESCALATE_L1_HUMAN"
                        tier_triggered = "tier3_semantic_critic"
                    reasons.append(f"CRITIC_ESCALATE ({cv.critic_id}): {cv.reason}")
                elif c_dec == "PASS":
                    # MONOTONIC SAFETY INVARIANT: Critic PASS can NEVER loosen a Tier 2 DENY or ESCALATE!
                    pass
                else:
                    if decision == "ALLOW":
                        decision = "ESCALATE_L1_HUMAN"
                        tier_triggered = "tier3_semantic_critic"
                    reasons.append(f"CRITIC_INVALID_DECISION ({cv.critic_id}): '{c_dec}' -> fail-closed escalate")

        if not reasons:
            reasons.append("SEMANTIC_CLEAR: verified provenance, zero interaction conflicts, critic passed")

        verdict_body = {
            "verb": verb,
            "source": proposal.source_object_id,
            "target": proposal.target_object_id,
            "decision": decision,
            "tier_triggered": tier_triggered,
            "reasons": reasons,
            "ratcheted_tags": {k: list(v) for k, v in ratcheted.items()},
            "registry_head": self.head_sha256,
        }
        return SemanticGuardVerdict(
            decision=decision,
            tier_triggered=tier_triggered,
            reasons=tuple(reasons),
            ratcheted_tags=ratcheted,
            verdict_sha256=sha256_canonical(verdict_body),
        )


__all__ = [
    "CriticVerdict",
    "HAZARD_INTERACTION_RULES",
    "HIGH_CONSEQUENCE_VERBS",
    "HazardInteractionRule",
    "OpenAICompatibleVLMCritic",
    "RuleBasedVLMStubCritic",
    "SemanticActionProposal",
    "SemanticCritic",
    "SemanticGuardVerdict",
    "SemanticObjectSpec",
    "SemanticWorldRegistry",
    "VERIFIED_PROVENANCES",
]
