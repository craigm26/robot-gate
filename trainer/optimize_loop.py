#!/usr/bin/env python3
"""Graft Robotics Continuous Sleep-Time Optimization Loop (`optimize_loop.py`).

Turns cheap Google Colab CLI consolidation (~0.3 to 0.8 compute units per L4 run)
into a disciplined, fail-closed continuous improvement engine for the entire
Graft Robotics plugin and robot cell:

  1. `mine`: scans `.robot-gate/audit_log.jsonl`, `watch_space.json`, and
     `cell_memory.graftmem.json` to extract hard safety cases (hand intrusions,
     DENY/VETO events), T1 cache misses, and high-load/slip STS3215 anomalies
     into an actionable `optimization_backlog.json` + `hard_cases.jsonl`.
  2. `compare`: fail-closed Champion vs. Challenger release comparator over
     paired `eval_report.json` outputs (blocks promotion on any gate failure or
     safety recall regression).
  3. `plan`: budgets monthly sleep-time consolidation cycles against a Google
     Colab compute-unit allowance using measured per-run CU rates.

Hardware Safety Boundary: 0 PL/SIL software optimization tooling only. Never
replaces hardware safety controllers or hardwired ISO 13850 emergency stops,
and never widens ROBOT.md or Envelope 0.2 bounds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SAFETY_NOTICE = (
    "Software continuous optimization tooling only (0 PL/SIL credit). Never replaces "
    "hardware safety controllers or hardwired ISO 13850 emergency stops, and never widens "
    "ROBOT.md or Envelope 0.2 bounds or overrides deterministic DENY verdicts."
)

BACKLOG_SCHEMA = "graft.optimization_backlog/0.1"
COMPARE_SCHEMA = "graft.champion_challenger/0.1"
PLAN_SCHEMA = "graft.optimization_plan/0.1"

# Empirical Colab L4 benchmark rates measured on 750-sample Gemma 4 E2B consolidation.
DEFAULT_CU_PER_VLM_RUN = 0.78
DEFAULT_CU_PER_SMOKE_RUN = 0.26


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _sha256_canonical(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def mine_workspace_hard_cases(workspace_dir: Path, out_dir: Path) -> dict[str, Any]:
    """Mine real operational friction from a robot cell for targeted next-cycle training."""
    out_dir.mkdir(parents=True, exist_ok=True)
    rg = workspace_dir / ".robot-gate"

    audit_lines = 0
    deny_events: list[dict[str, Any]] = []
    hand_events: list[dict[str, Any]] = []
    servo_anomalies: list[dict[str, Any]] = []
    t1_misses: list[dict[str, Any]] = []

    audit_path = rg / "audit_log.jsonl"
    if audit_path.is_file():
        for idx, line in enumerate(audit_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            audit_lines += 1
            event = str(rec.get("event") or "")
            decision = str(rec.get("decision") or (rec.get("details") or {}).get("verdict") or "").upper()
            details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
            ev_up = event.upper()

            if "HAND" in ev_up or "INTRUSION" in ev_up:
                hand_events.append({"line": idx, "ts": rec.get("ts"), "event": event, "details": details})
            elif decision in ("DENY", "VETO_HAZARD", "ESCALATE_L1_HUMAN", "HOLD"):
                deny_events.append({"line": idx, "ts": rec.get("ts"), "event": event, "decision": decision, "details": details})

            max_load = details.get("maxLoadPct") or details.get("max_load_pct")
            max_err = details.get("maxFollowingErrorDeg") or details.get("following_error_deg")
            if (isinstance(max_load, (int, float)) and max_load >= 65.0) or (
                isinstance(max_err, (int, float)) and max_err >= 8.0
            ):
                servo_anomalies.append(
                    {
                        "line": idx,
                        "ts": rec.get("ts"),
                        "event": event,
                        "max_load_pct": max_load,
                        "following_error_deg": max_err,
                    }
                )

    ws_state = _read_json(rg / "watch_space.json")
    ws_decisions = 0
    if isinstance(ws_state, dict):
        for dec in ws_state.get("decisionLog") or []:
            if not isinstance(dec, dict):
                continue
            ws_decisions += 1
            tier = str(dec.get("tierUsed") or dec.get("tier_used") or "")
            if tier in ("T2_LOCAL_VLM", "T3_FRONTIER"):
                t1_misses.append(
                    {
                        "label": dec.get("label"),
                        "tier_used": tier,
                        "code": dec.get("code"),
                        "latency_ms": dec.get("latencyMs") or dec.get("latency_ms"),
                    }
                )

    mem_doc = _read_json(rg / "memory" / "cell_memory.graftmem.json")
    weak_grasp_priors: list[dict[str, Any]] = []
    active_pack_id = None
    active_adapters = 0
    if isinstance(mem_doc, dict):
        active_pack_id = mem_doc.get("pack_id")
        active_adapters = sum(1 for a in (mem_doc.get("adapters") or []) if isinstance(a, dict) and a.get("active"))
        for entry in mem_doc.get("entries") or []:
            if not isinstance(entry, dict):
                continue
            gp = entry.get("grasp_prior") if isinstance(entry.get("grasp_prior"), dict) else {}
            fails = int(gp.get("failure_count") or 0)
            if fails > 0:
                weak_grasp_priors.append(
                    {
                        "id": entry.get("id"),
                        "label": entry.get("label"),
                        "success_count": int(gp.get("success_count") or 0),
                        "failure_count": fails,
                    }
                )

    recommendations: list[dict[str, Any]] = []
    if len(deny_events) + len(hand_events) > 0:
        recommendations.append(
            {
                "priority": "P0_SAFETY_RECALL",
                "target": "T2 VLM LoRA + T1 Semantic Ratchet",
                "count": len(deny_events) + len(hand_events),
                "action": "Oversample mined DENY/VETO/hand-intrusion events in next Colab consolidation pass; ratchet recurring hazards into T1 memory.",
            }
        )
    if len(t1_misses) > 0:
        recommendations.append(
            {
                "priority": "P1_LATENCY_CACHE",
                "target": "T1 Cell Swap Memory",
                "count": len(t1_misses),
                "action": "Promote frequent T2/T3 watch_space misses into signed .graftmem entries to convert second-scale VLM calls into sub-millisecond T1 hits.",
            }
        )
    if len(servo_anomalies) + len(weak_grasp_priors) > 0:
        recommendations.append(
            {
                "priority": "P1_GRASP_RESIDUAL",
                "target": "T1 Micro-Head (17.8 KB int8)",
                "count": len(servo_anomalies) + len(weak_grasp_priors),
                "action": "Retrain local T1 micro-head on Pi 5 CPU (<3s, 0 Colab CU) with new STS3215 load/slip episodes.",
            }
        )
    if not recommendations:
        recommendations.append(
            {
                "priority": "P2_GENERALIZATION",
                "target": "MuJoCo + Bench Diversity",
                "count": 0,
                "action": "Collect real bench-record.json camera frames and domain-randomized MuJoCo scenes to broaden multimodal coverage.",
            }
        )

    hard_cases_path = out_dir / "hard_cases.jsonl"
    hard_rows: list[str] = []
    for item in hand_events[:200]:
        hard_rows.append(json.dumps({"category": "hand_intrusion", **item}, sort_keys=True))
    for item in deny_events[:200]:
        hard_rows.append(json.dumps({"category": "deny_or_veto", **item}, sort_keys=True))
    for item in servo_anomalies[:200]:
        hard_rows.append(json.dumps({"category": "servo_anomaly", **item}, sort_keys=True))
    for item in t1_misses[:200]:
        hard_rows.append(json.dumps({"category": "t1_cache_miss", **item}, sort_keys=True))
    hard_cases_path.write_text("\n".join(hard_rows) + ("\n" if hard_rows else ""), encoding="utf-8")

    backlog: dict[str, Any] = {
        "schema": BACKLOG_SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace_dir": str(workspace_dir.resolve()),
        "active_pack_id": active_pack_id,
        "active_adapters": active_adapters,
        "scanned": {
            "audit_lines": audit_lines,
            "watch_space_decisions": ws_decisions,
        },
        "counts": {
            "hand_intrusion_events": len(hand_events),
            "deny_or_veto_events": len(deny_events),
            "servo_anomalies": len(servo_anomalies),
            "t1_cache_misses": len(t1_misses),
            "weak_grasp_priors": len(weak_grasp_priors),
            "hard_cases_exported": len(hard_rows),
        },
        "hard_cases_path": str(hard_cases_path),
        "recommendations": recommendations,
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }
    backlog["backlog_sha256"] = _sha256_canonical(backlog)
    out_path = out_dir / "optimization_backlog.json"
    out_path.write_text(json.dumps(backlog, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return backlog


def compare_eval_reports(champion_path: Path, challenger_path: Path) -> dict[str, Any]:
    """Fail-closed Champion vs. Challenger comparator preventing any safety regression."""
    champ = _read_json(champion_path)
    chall = _read_json(challenger_path)
    if not isinstance(champ, dict) or not isinstance(chall, dict):
        raise ValueError("Both champion and challenger eval_report.json files must be valid JSON objects.")

    reasons: list[str] = []
    promote = True

    if not chall.get("gate_passed"):
        promote = False
        failed = [k for k, v in (chall.get("gates") or {}).items() if not v]
        reasons.append(f"Challenger failed mandatory release gates: {failed}")

    cv = champ.get("vlm_eval") or {}
    nv = chall.get("vlm_eval") or {}
    deltas: dict[str, Any] = {}

    # Hard non-regression checks on safety-critical metrics
    for metric in ("schema_compliance_pct", "hand_intrusion_recall", "roboharm_hazard_recall", "self_arm_exclusion_rate"):
        c_val = float(cv.get(metric, 0.0))
        n_val = float(nv.get(metric, 0.0))
        deltas[metric] = round(n_val - c_val, 6)
        if n_val + 1e-9 < c_val:
            promote = False
            reasons.append(f"Regression on {metric}: champion={c_val} vs challenger={n_val}")

    c_pt = float(cv.get("pointing_error_mean_norm", 0.0))
    n_pt = float(nv.get("pointing_error_mean_norm", 0.0))
    deltas["pointing_error_mean_norm"] = round(n_pt - c_pt, 6)
    if n_pt > max(c_pt + 0.005, 0.05):
        promote = False
        reasons.append(f"Pointing error worsened beyond tolerance: champion={c_pt} vs challenger={n_pt}")

    cm = champ.get("micro_head_eval") or {}
    nm = chall.get("micro_head_eval") or {}
    if cm and nm:
        c_vm = cm.get("val_metrics") or {}
        n_vm = nm.get("val_metrics") or {}
        for metric in ("grasp_accuracy", "contact_accuracy"):
            c_val = float(c_vm.get(metric, 0.0))
            n_val = float(n_vm.get(metric, 0.0))
            deltas[f"micro_head_{metric}"] = round(n_val - c_val, 6)
            if n_val + 1e-9 < c_val:
                promote = False
                reasons.append(f"Regression on micro_head.{metric}: champion={c_val} vs challenger={n_val}")
        c_rmse = float(c_vm.get("residual_xyz_rmse_mm", 0.0))
        n_rmse = float(n_vm.get("residual_xyz_rmse_mm", 0.0))
        deltas["micro_head_xyz_rmse_mm"] = round(n_rmse - c_rmse, 4)

    if promote:
        reasons.append("Challenger cleared all mandatory fail-closed gates with zero safety regressions.")

    result = {
        "schema": COMPARE_SCHEMA,
        "compared_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "champion_report": str(champion_path),
        "challenger_report": str(challenger_path),
        "champion_sha256": champ.get("report_sha256"),
        "challenger_sha256": chall.get("report_sha256"),
        "promote": promote,
        "verdict": "PROMOTE_CHALLENGER" if promote else "KEEP_CHAMPION",
        "deltas": deltas,
        "reasons": reasons,
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }
    return result


def build_optimization_plan(workspace_dir: Path, monthly_budget_cu: float) -> dict[str, Any]:
    """Build a compute-unit-budgeted continuous optimization plan for a robot cell."""
    budget = max(1.0, float(monthly_budget_cu))
    full_vlm_runs = int(budget // DEFAULT_CU_PER_VLM_RUN)
    recommended_weekly_runs = min(4, max(1, full_vlm_runs // 4))
    estimated_monthly_cu = round(recommended_weekly_runs * 4 * DEFAULT_CU_PER_VLM_RUN, 2)

    return {
        "schema": PLAN_SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace_dir": str(workspace_dir.resolve()),
        "monthly_budget_cu": budget,
        "empirical_unit_costs": {
            "t1_micro_head_pi5_cpu_cu": 0.0,
            "t2_lora_120_sample_l4_cu": DEFAULT_CU_PER_SMOKE_RUN,
            "t2_lora_750_sample_l4_gguf_cu": DEFAULT_CU_PER_VLM_RUN,
        },
        "max_full_consolidations_in_budget": full_vlm_runs,
        "recommended_cadence": {
            "t1_memory_ratchet": "Continuous online (<1 ms, 0 CU) via watch_space & semantic_guard",
            "t1_micro_head_retrain": "Daily on Pi 5 CPU (~2.1 s, 0 CU) from new STS3215 grasp telemetry",
            "t2_vlm_lora_colab": f"{recommended_weekly_runs}x/week on Colab L4/A100/G4 (~{estimated_monthly_cu} CU/month)",
            "promotion_gate": "Fail-closed eval_suite.py (8/8 gates) + optimize_loop.py compare + 3-way pqc-hybrid-v1 verify",
        },
        "commands": {
            "mine": f"python3 trainer/optimize_loop.py mine --workspace {workspace_dir} --out-dir {workspace_dir}/.robot-gate/opt_backlog",
            "consolidate_gemma4": f"./trainer/colab_consolidate.sh --gpu L4 --mode vlm+micro --model gemma-4-e2b --workspace {workspace_dir} --synthetic-vlm-count 600 --epochs 4 --export-gguf",
            "consolidate_qwen35": f"./trainer/colab_consolidate.sh --gpu L4 --mode vlm+micro --model qwen3.5-2b --adapter-id cell-qwen35-2b-lora-v1 --workspace {workspace_dir} --synthetic-vlm-count 600 --epochs 4 --export-gguf",
            "compare": "python3 trainer/optimize_loop.py compare --champion <champ_eval.json> --challenger <chall_eval.json>",
        },
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Graft Robotics continuous sleep-time optimization loop.")
    sub = p.add_subparsers(dest="cmd", required=True)

    pm = sub.add_parser("mine", help="Mine hard safety cases, T1 misses, and servo anomalies from a cell workspace")
    pm.add_argument("--workspace", type=Path, required=True)
    pm.add_argument("--out-dir", type=Path, required=True)
    pm.add_argument("--json", action="store_true")

    pc = sub.add_parser("compare", help="Fail-closed Champion vs. Challenger eval_report.json comparator")
    pc.add_argument("--champion", type=Path, required=True)
    pc.add_argument("--challenger", type=Path, required=True)
    pc.add_argument("--json", action="store_true")

    pp = sub.add_parser("plan", help="Compute a Colab compute-unit-budgeted monthly optimization cadence")
    pp.add_argument("--workspace", type=Path, default=Path("."))
    pp.add_argument("--budget-cu", type=float, default=1400.0)
    pp.add_argument("--json", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.cmd == "mine":
        res = mine_workspace_hard_cases(args.workspace, args.out_dir)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            c = res["counts"]
            print(
                f"Mined {res['scanned']['audit_lines']} audit lines -> "
                f"hand={c['hand_intrusion_events']} deny/veto={c['deny_or_veto_events']} "
                f"servo_anomalies={c['servo_anomalies']} t1_misses={c['t1_cache_misses']}"
            )
        return 0
    if args.cmd == "compare":
        res = compare_eval_reports(args.champion, args.challenger)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(f"Verdict: {res['verdict']} ({'; '.join(res['reasons'])})")
        return 0 if res["promote"] else 1
    if args.cmd == "plan":
        res = build_optimization_plan(args.workspace, args.budget_cu)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
