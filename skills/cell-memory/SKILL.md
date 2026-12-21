---
name: cell-memory
description: Manage Graft Robotics signed Cell Swap Memory packs (.graftmem.json, graft.cell_memory/0.1), SHA-256 pinned adjustable weights (T1 int8/ONNX Micro-Head, T2 Ollama/vLLM multi-LoRA/llama.cpp VLM adapters), the 4-tier Latency Cascade, and Google Colab CLI sleep-time consolidation.
---

# Cell Swap Memory, Adjustable Weights & Latency Cascade (`0 PL/SIL`)

Operate Graft Robotics' opt-in **4-tier Latency & Memory Cascade** so recurring tabletop objects, grasp priors, and hazard vetoes resolve at sub-millisecond CPU speed without calling a VLM on every tick.

## Non-Negotiable Invariants

- **0 PL/SIL Credit & Hardwired ISO 13850 E-Stop:** Cell Swap Memory (`.graftmem.json`), T1 Micro-Heads, opt-in JEPA latent encoders/world models (`jepa_world_model`, `jepa_360_encoder`), T2 Local VLMs/LoRA adapters, Phase-2 SmolVLA skills, and `robot-gate` software checks provide **0 PL/SIL** functional-safety credit and never replace hardware safety controllers, physical guarding, or a hardwired **ISO 13850 E-stop**.
- **Monotonic Safety Invariant:** Memory entries and weight adapters can **never** widen signed `ROBOT.md` / Envelope 0.2 bounds, shrink keep-outs, or override deterministic `DENY` / `ESCALATE_L1_HUMAN`. They may only add or retain tighter hazard vetoes (`veto_hazard`, `escalate_l1`).
- **Offline Layer 1 Core (Default OFF):** Base installs carry 0 MB ML weight bloat. Layer 2 `gate.yaml` integrations (`cell_memory`, `local_vlm`, `micro_head`) default to `enabled: false` and all local VLM endpoints are strictly loopback-only (`127.0.0.1` / `localhost`).

## Workflow

1. **Inspect Memory, Cascade Telemetry & Signatures (`L0_OBSERVE`):**
   - Call `get_cell_status` (check compact `cellMemory` summary) and `cell_memory(action="status")` or open `open_workbench(tab="cell")` to view the **Memory & Weights (Latency Cascade)** drawer (Guided status strip, Operator cascade bar & Swap Pack selector, Engineer pack/adapter manager).
   - Verify `.robot-gate/memory/cell_memory.graftmem.json` (`graft.cell_memory/0.1`) offline via `cell_memory(action="verify")`, `robot-gate memory verify --dir . --require-pq`, or Rust `graft-verify memory .robot-gate/memory/cell_memory.graftmem.json --pubkey .robot-gate/keys/robot_gate.pub.json --adapters-dir .robot-gate/memory/adapters --require-pq --json` (both ML-DSA-65 and Ed25519 halves + RFC 8785 JCS `pack_sha256` must verify).
2. **Remember, Recall & Swap `.graftmem.json` Packs (T1 Sub-Millisecond Path):**
   - Promote verified tabletop marks or hazard vetoes into signed memory via `cell_memory(action="remember", ...)` (or Workbench **Promote Mark to Memory** / `robot-gate memory remember`).
   - Run fast similarity recall (`cosine` + metric `size_mm` + STS3215 `servoLoadPct`) via `cell_memory(action="recall", ...)` or `robot-gate memory recall --dir . --label "<obj>" --json`.
   - List and atomically swap task/shift packs in `.robot-gate/memory/packs/<pack_id>.graftmem.json` via `cell_memory(action="list_packs")` and `cell_memory(action="swap", packId="...")` (or `robot-gate memory swap <pack_id> --require-pq`), which verifies `pqc-hybrid-v1` before activating.
3. **Configure Loopback T2 VLM & Pin Adjustable Weights (SHA-256):**
   - Configure T2 loopback backends (`ollama` `:11434` default `gemma4:e2b`, `vllm` multi-LoRA `:8000`, `llama_cpp` `:8081`) via `cell_memory(action="set_cascade", ...)` or `watch_space` (`localVlmBackend`, `localVlmEndpoint`, `localVlmAdapter`, `useCellMemory`, `autoRatchetMemory`, `t1ConfidenceThreshold`, `t3EscalationEnabled`). Print loopback serving commands via `robot-gate model pull-spec --backend <ollama|vllm|llama_cpp|onnxruntime>`.
   - Register and activate T1 `<5 MB` Micro-Heads (`graft_micro_head.json` / `.onnx`), T1/T2 JEPA adapters (`jepa_world_model`, `jepa_360_encoder`, loopback `jepa_sidecar`), or T2 LoRA adapters with pinned 64-hex SHA-256 digests (`safety_credit: "0_PL_SIL"`) via `cell_memory(action="register_adapter" | "activate_adapter")` or `robot-gate model register` / `activate` / `verify --require-pq`. Keep raw pixels off the decision boundary (`docs/JEPA_WORLD_MODEL_PRINCIPLE.md`).
4. **Sleep-Time Consolidation via Google Colab CLI (`trainer/`):**
   - Export signed cell memories, `bench-record.json`, and `.robot-gate/audit_log.jsonl` via `cell_memory(action="export_dataset")` or `robot-gate memory export-dataset`.
   - Validate offline (0 Colab compute units): `./trainer/colab_consolidate.sh --gpu G4 --mode all --model gemma-4-e2b --workspace . --dry-run`.
   - Run live Colab GPU consolidation (`L4 | A100 | H100 | G4` 96 GB Blackwell, with `trap cleanup EXIT INT TERM` auto-`colab stop`) and register new adapters **only** after `trainer/eval_suite.py` exits `0` (100% JSON schema compliance, 0 false-negative hand-intrusion recall, pointing error `<= 0.05`, 100% self-arm exclusion, 100% RoboHarm recall, micro-head `<5 MB`).
   - Benchmark local Pi 5 / host latency with `python3 trainer/benchmark_cascade.py --runs 500 --warmup 25` or `robot-gate memory benchmark --dir . --json`.
5. **Audit & Motion Handoff:**
   - Every proposed move carrying cascade provenance (`cascadeProvenance`) still executes strictly through T0 `propose_motion` (showing the provenance pill + `Gated by graft-core Envelope 0.2 · 0 PL/SIL` on `ui/motion-approval.html`) -> human confirmation of the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one) -> `execute_verified_motion`.
   - Check `run_compliance_check(check="change_status")` or invoke `cell-auditor` after swapping packs or activating weights. See [docs/CELL_MEMORY_AND_MODELS.md](../../docs/CELL_MEMORY_AND_MODELS.md) and [docs/JEPA_WORLD_MODEL_PRINCIPLE.md](../../docs/JEPA_WORLD_MODEL_PRINCIPLE.md).
