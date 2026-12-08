---
description: Manage signed Cell Swap Memory packs (.graftmem.json, graft.cell_memory/0.1), SHA-256 pinned adjustable weights (T1 Micro-Head, T2 Ollama/vLLM/llama.cpp VLM LoRA), and Google Colab CLI sleep-time consolidation.
argument-hint: "[status | remember <label> | recall <label> | swap <pack_id> | verify | adapters | cascade | export | consolidate]"
---

# Cell Swap Memory, Adjustable Weights & Latency Cascade (`0 PL/SIL`)

Action: `$ARGUMENTS`

- **Boundary (`0 PL/SIL` & Monotonic Safety Invariant):** Cell Swap Memory (`.graftmem.json`), T1 Micro-Heads (`<5 MB`), T2 Local VLMs/LoRA adapters, and SmolVLA skills provide **0 PL/SIL** functional-safety credit, never widen signed `ROBOT.md` / Envelope 0.2 bounds or override deterministic `DENY`, and never replace a hardware safety controller or hardwired **ISO 13850** E-stop. Layer 2 integrations (`cell_memory`, `local_vlm`, `micro_head`) default OFF in `gate.yaml`.
- **1. Inspect or verify (`L0_OBSERVE`):** Call `get_cell_status` (`cellMemory` summary) and `cell_memory(action="status")` (default when `$ARGUMENTS` is empty) or `cell_memory(action="verify")` to check `.robot-gate/memory/cell_memory.graftmem.json` `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) + RFC 8785 JCS `pack_sha256` and adapter SHA-256 digests. Offline CLI / Rust parity: `robot-gate memory verify --dir . --require-pq` and `graft-verify memory .robot-gate/memory/cell_memory.graftmem.json --pubkey .robot-gate/keys/robot_gate.pub.json --require-pq --json`.
- **2. Dispatch memory, adapter, or cascade action:**
  - `remember` / `recall`: call `cell_memory(action="remember" | "recall", ...)` for sub-millisecond T1 lookup (`cosine` + `size_mm` + STS3215 load).
  - `swap`: call `cell_memory(action="list_packs")` then `cell_memory(action="swap", packId=...)` (verifies `pqc-hybrid-v1` before activating).
  - `adapters` / `cascade`: call `cell_memory(action="register_adapter" | "activate_adapter" | "set_cascade", ...)` for SHA-256 pinned adapters (`safety_credit: "0_PL_SIL"`) and strictly loopback T2 VLM backends (`ollama` `:11434`, `vllm` multi-LoRA `:8000`, `llama_cpp` `:8081`).
  - `export` / `consolidate`: call `cell_memory(action="export_dataset")` and surface `./trainer/colab_consolidate.sh --gpu G4 --mode all --model gemma-4-e2b --workspace . --dry-run` (register new adapters only after `trainer/eval_suite.py` exits `0`).
- **3. Report & audit:** Open `open_workbench(tab="cell")` (**Memory & Weights** drawer) for visual pack/adapter management, summarize status and hashes in 2-4 lines, and run `run_compliance_check(check="change_status")` or `cell-auditor` after pack swaps or adapter activations.
