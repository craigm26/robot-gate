# Cell Swap Memory, Adjustable Weights & 4-Tier Latency Cascade

Graft Robotics pairs its offline deterministic pre-flight gate with an opt-in **4-tier Latency & Memory Cascade** so recurring tabletop objects, verified grasp priors, and hazard vetoes resolve in **sub-millisecond CPU time** instead of calling a slow vision-language model on every tick.

> **Hardware Safety Boundary (`0 PL/SIL`) & Monotonic Safety Invariant:**
> - **0 PL/SIL Credit:** Cell Swap Memory (`.graftmem.json`), T1 ONNX / int8 Micro-Heads, T2 Local VLMs & LoRA adapters (Ollama, vLLM, llama.cpp), Phase-2 SmolVLA skills, and `robot-gate` software checks provide **0 PL/SIL** functional-safety credit. They never replace a dedicated hardware safety controller, physical guarding, an ISO 12100 risk assessment, or a hardwired **ISO 13850** Emergency Stop (E-stop) within reach.
> - **Monotonic Safety Invariant:** Memory entries, grasp priors, and weight adapters can **never** widen signed `ROBOT.md` / Envelope 0.2 workspace bounds, shrink keep-out zones, bypass physical joint stops, or override a deterministic `DENY` or `ESCALATE_L1_HUMAN` verdict. They may add or retain tighter hazard vetoes (`veto_hazard`, `escalate_l1`), never relax T0 bounds.
> - **Offline Layer 1 Core (0 MB Weight Bloat):** Base installs (`robot-gate` and `robot-gate[server]`) carry zero ML weights and make zero outbound network calls. Layer 2 `gate.yaml` integrations (`cell_memory`, `local_vlm`, `micro_head`) all default to `enabled: false`.

---

## 1. 4-Tier Latency & Memory Cascade Architecture

```text
  Camera / OAK-D / iPhone LiDAR / STS3215 Servo Telemetry (0 PL/SIL inputs)
                                     |
                                     v
  +------------------------------------------------------------------------+
  | T0: Deterministic Gate (ALWAYS ACTIVE - Layer 1 Offline Core)          |
  |   graft-core Envelope 0.2 swept-path, physical joint stops, hand       |
  |   intrusion fail-closed (HOLD_HAND_INTRUSION), pqc-hybrid-v1 charter   |
  |   Pi 5 CPU P50: 0.0189 ms | Hard DENY cannot be overridden by T1-T3    |
  +------------------------------------------------------------------------+
                                     | ALLOW / scene perception tick
                                     v
  +------------------------------------------------------------------------+
  | T1: Signed Cell Swap Memory + Ultra-Small Micro-Head (Opt-In, Local)   |
  |   a) graft.cell_memory/0.1 (.robot-gate/memory/cell_memory.graftmem.json)
  |      32-dim deterministic visual/spatial embedder (or optional ONNX)   |
  |      + cosine / metric size_mm / STS3215 load match                    |
  |      Pi 5 CPU P50: 0.0612 ms (Python) / 0.609 ms (Node.js MCP hit)     |
  |   b) Micro-Head (37->64->32->9 int8, 17.6 KB; <5 MB ONNX/JSON budget)  |
  |      grasp probability + 4-class contact state + bounded residual      |
  |      Pi 5 CPU P50: 0.0681 ms                                           |
  +------------------------------------------------------------------------+
                    | T1 hit (>= threshold)           | T1 miss / novel scene
                    v                                 v
         Skip VLM; return cached           +-----------------------------------+
         policy + grasp prior              | T2: Local VLM + Adjustable LoRA   |
         (provenance: T1_MEMORY)           |   Loopback ONLY (127.0.0.1):      |
                                           |   - Ollama (:11434, gemma4:e2b)   |
                                           |   - vLLM multi-LoRA (:8000)       |
                                           |   - llama.cpp (:8081)             |
                                           |   Verified detections & hazard    |
                                           |   vetoes auto-ratchet into T1     |
                                           +-----------------------------------+
                                                             | still ambiguous
                                                             v (if enabled)
                                           +-----------------------------------+
                                           | T3: Frontier Escalation (Opt-In)  |
                                           |   Novel tasks / operator reasoning|
                                           |   Verified outcomes ratchet -> T1 |
                                           +-----------------------------------+
                                     |
                                     v
      Every physical move STILL gates through T0 propose_motion ->
      human + ISO 13850 E-stop confirmation -> execute_verified_motion (:8785)
```

### Real Raspberry Pi 5 Benchmark Numbers

Measured locally on **Raspberry Pi 5** (ARM Cortex-A76, `aarch64`, 4 cores, Python 3.13.5, NumPy 2.2.4) using `python3 trainer/benchmark_cascade.py --runs 500 --warmup 25`, `robot-gate memory benchmark --entries 50 --iterations 200 --json`, and live Node.js MCP `scripts/validate-plugin.mjs`:

| Tier | Stage / Runtime | Runs | P50 (ms) | P95 (ms) | P99 (ms) | Mean (ms) | Notes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| **T0** | Deterministic Gate (Envelope 0.2 + Kay-Kajiya 12-wp swept-path + hand check) | 500 | **0.0189** | **0.0190** | **0.0193** | **0.0190** | Always active; 12 waypoints, 3 keep-outs, joint limits |
| **T1** | Cell Swap Memory Lookup (64 entries, embed + cosine + `size_mm` + STS3215 load) | 500 | **0.0612** | **0.0736** | **0.1518** | **0.0644** | Python `trainer/benchmark_cascade.py` (CPU only) |
| **T1** | Python CLI `robot-gate memory benchmark` (50 entries: embedder / recall / micro-head) | 200 | **0.063 / 0.633 / 0.020** | n/a | n/a | n/a | Zero-dependency Python runtime (`cell_memory.py`) |
| **T1** | Node.js MCP `scripts/cell-memory.mjs` live T1 recall hit | live | **0.609** | n/a | n/a | n/a | Measured end-to-end via `validate-plugin.mjs` |
| **T1** | Micro-Head Inference (`37->64->32->9` int8 quantized, **17.6 KB**) | 500 | **0.0681** | **0.0741** | **0.0966** | **0.0695** | Pure NumPy / ONNX `<5 MB` weight budget |
| **T2** | Local VLM Loopback (`127.0.0.1:11434` Ollama / `:8000` vLLM / `:8081` llama.cpp) | 0 | `skipped_offline` | n/a | n/a | n/a | Gracefully skipped when local daemon is stopped; invoked only on T1 miss |
| **T3** | Frontier Escalation (opt-in) | opt-in | network-bound | n/a | n/a | n/a | Disabled unless explicitly enabled; outcomes ratchet to T1 |

Reproduce locally at any time:

```bash
python3 trainer/benchmark_cascade.py --runs 500 --warmup 25
robot-gate memory benchmark --dir . --entries 50 --iterations 200 --json
```

---

## 2. Signed Cell Swap Memory (`graft.cell_memory/0.1`)

### Directory Layout

All memory packs and adapter metadata stay strictly local inside the robot cell workspace:

```text
<workspace>/
  .robot-gate/
    keys/
      robot_gate.key.json               # Local pqc-hybrid-v1 private key (0600)
      robot_gate.pub.json               # Local pqc-hybrid-v1 public key
    memory/
      cell_memory.graftmem.json         # Active signed memory pack
      packs/
        <pack_id>.graftmem.json         # Swappable task/shift/fixture packs
      adapters/
        <adapter_files>                 # Locally pinned ONNX / int8 JSON / LoRA artifacts
```

### Canonical Schema & 3-Way Cross-Engine Cryptography

`graft.cell_memory/0.1` achieves byte-identical RFC 8785 JCS and `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) parity across **Python** (`robot-gate/src/robot_gate/cell_memory.py`), **Node.js** (`scripts/cell-memory.mjs`), and **Rust** (`graft-verify/src/cell_memory.rs`). Both cryptographic halves must verify; any 1-byte tamper fails closed across all three engines.

- **`pack_sha256`:** 64-character lowercase hex SHA-256 of `UTF-8(RFC8785-JCS(doc without ["pack_sha256", "signature"]))`. (Verifiers also tolerate an optional `"sha256:"` prefix while rejecting mismatches or malformed hashes.)
- **`signature`:** Single object signed over `UTF-8(RFC8785-JCS(doc without ["signature"]))` (so `pack_sha256` IS covered by the signature):
  ```json
  {
    "alg": "pqc-hybrid-v1",
    "canonicalization": "RFC8785-JCS",
    "kid": "<RFC 7638 Ed25519 OKP JWK thumbprint b64url>",
    "pq_kid": "<8-hex sha256(ml_dsa_pub)[:8]>",
    "sha256": "<64-hex SHA-256 of signed canonical bytes>",
    "sig": "pqc-hybrid-v1.<ed25519_b64url>.<mldsa65_b64url>",
    "signed_at": "2026-12-07T00:00:00Z"
  }
  ```
  All three verifiers enforce strict no-downgrade and `--require-pq`, and also accept array-form `signature` lists if encountered.
- **Required top-level fields:** `schema` (`"graft.cell_memory/0.1"`), `pack_id`, `cell_id`, `preset_id`, `robot_md_sha256`, `updated_at`, `safety_notice` (must state `0 PL/SIL` and `ISO 13850`), `embedding_spec`, `entries`, `adapters`, `cascade_policy`, `cascade_stats`, `pack_sha256`, `signature`.
- **Entry fields (`entries[]`):** `id`, `label`, `role`, `policy` (`allow` | `escalate_l1` | `veto_hazard`), `hazard_tags`, `size_mm`, `xyz_m`, `visual_embedding`, `grasp_prior` (`dx_m`, `dy_m`, `dz_m`, `yaw_deg`, `gripper_pct`, `expected_load_pct`, `success_count`, `failure_count`), `provenance` (`source_tier`, `ratcheted_at`, `confidence`, `receipt_sha256`).
- **Adapter fields (`adapters[]`):** `id`, `kind` (`lora_vlm` | `onnx_grasp_head` | `onnx_embedder` | `micro_vla` | `jepa_world_model` | `jepa_360_encoder`), `base_model`, `backend` (`ollama` | `vllm` | `llama_cpp` | `onnxruntime` | `jepa_sidecar`), `path_or_ref`, `sha256` (64-hex pinned digest), `size_mb`, `eval_metrics`, `active`, `safety_credit: "0_PL_SIL"`.

### Swappable `.graftmem.json` Pack Workflow

Swap domain memories cleanly between tasks, shifts, or fixtures (for example `sorting-mat`, `pcb-kitting`, `night-inspection`) without changing signed `ROBOT.md` bounds:

```bash
# 1. Initialize and sign the active Cell Swap Memory pack (ML-DSA-65 + Ed25519)
robot-gate memory init --dir . --pack-id sorting-mat

# 2. Ratchet a verified object or hazard entry into signed memory
robot-gate memory remember --dir . --label "red_lego_brick" --source-tier T2 --confidence 0.94

# 3. Run sub-millisecond Tier-1 similarity recall (cosine + size_mm + STS3215 load)
robot-gate memory recall --dir . --label "red_lego_brick" --load-pct 18.0 --json

# 4. List packs and atomically swap (verifies pqc-hybrid-v1 signature before activating)
robot-gate memory list --dir .
robot-gate memory swap pcb-kitting --dir . --create --require-pq

# 5. Offline cross-engine verification (Python CLI or standalone Rust crate)
robot-gate memory verify --dir . --require-pq
graft-verify memory .robot-gate/memory/cell_memory.graftmem.json \
  --pubkey .robot-gate/keys/robot_gate.pub.json \
  --adapters-dir .robot-gate/memory/adapters \
  --require-pq --json
```

In the **Workbench MCP Apps UI (`ui/workbench.html`)**, open the **Memory & Weights (Latency Cascade)** drawer:
- **Guided mode:** 1-line status pill (`#guidedMemoryStrip`) showing active `.graftmem` pack, T1 hit rate, latency, `pqc-hybrid-v1` status, and `0 PL/SIL` / `ISO 13850` notice.
- **Operator mode:** 4-tier live Latency Cascade bar (`T0 / T1 / T2 / T3`), Swap Pack selector, 1-click **Promote Mark to Memory** (`+ Memory` on scene marks), and T2 local VLM opt-in toggle.
- **Engineer mode:** Full signed pack manager (`pqc-hybrid-v1` badge, `pack_sha256`, `robot_md_sha256`, `kid`/`pq_kid`, Create/Init/Verify Pack), ratcheted entries table, Adjustable Weights table with SHA-256 pinning and 1-click Activate/Deactivate, loopback T2 backend switcher (`Ollama` / `vLLM multi-LoRA` / `llama.cpp`), and **Export Dataset for Colab G4/H100**.

---

## 3. Adjustable Weights & Loopback Local Serving (T1 Micro-Head & T2 VLM)

All local model endpoints are strictly **loopback-only (`127.0.0.1` / `localhost`)** by default to prevent accidental external exfiltration or unauthenticated remote model injection.

### Supported Backends

| Backend | Default Loopback Endpoint | Role & Adapter Mechanism | Inspect Spec Command |
| --- | --- | --- | --- |
| **Ollama** | `http://127.0.0.1:11434` (`/api/chat`) | T2 Local VLM (`gemma4:e2b` default) or fine-tuned GGUF/Modelfile tag | `robot-gate model pull-spec --backend ollama --model gemma4:e2b` |
| **vLLM multi-LoRA** | `http://127.0.0.1:8000` (`/v1/chat/completions`) | T2 Local VLM serving base model + hot-swappable PEFT LoRA adapters by adapter name | `robot-gate model pull-spec --backend vllm --model google/gemma-4-E2B-it --adapter cell-lora-v1` |
| **llama.cpp** | `http://127.0.0.1:8081` (`/v1/chat/completions`) | Lightweight C++ loopback `llama-server` with GGUF base + `--lora` adapter | `robot-gate model pull-spec --backend llama_cpp --model gemma-4-e2b.gguf --adapter cell-lora.gguf` |
| **ONNX Runtime / int8 JSON** | In-process CPU | T1 Grasp/Contact/Residual Micro-Head (`<5 MB`; `17.6 KB` int8 JSON) or ONNX embedder | `robot-gate model pull-spec --backend onnxruntime` |
| **JEPA Sidecar (`jepa_sidecar`)** | `http://127.0.0.1:8791` (loopback only) | Opt-in T1/T2 latent world model (`jepa_world_model`) or spherical 360-degree encoder (`jepa_360_encoder`); emits zero-pixel structured facts (`<= 4096 B`) upstream of decision layers (`0 PL/SIL`) | See [JEPA_WORLD_MODEL_PRINCIPLE.md](JEPA_WORLD_MODEL_PRINCIPLE.md) |

### Pinning, Activating & Verifying Adapters

Every adapter carries `safety_credit: "0_PL_SIL"` and a pinned 64-hex SHA-256 digest stored inside the signed `.graftmem.json` pack:

```bash
# Install optional lightweight extras ONLY if using ONNX Runtime or local VLM HTTP clients
uv tool install "robot-gate[memory]"     # numpy>=1.26, onnxruntime>=1.18
uv tool install "robot-gate[vlm]"        # httpx>=0.27, Pillow>=10.0

# Register a locally trained micro-head or LoRA adapter (computes SHA-256 automatically for local files)
robot-gate model register --dir . \
  --id cell-micro-head-v1 \
  --kind onnx_grasp_head \
  --backend onnxruntime \
  --base-model graft-mlp-37x64x32x9 \
  --path .robot-gate/memory/adapters/graft_micro_head.json \
  --activate

# Inspect, activate/deactivate, and offline-verify pack signature + on-disk adapter SHA-256 digests
robot-gate model status --dir . --verify
robot-gate model activate cell-micro-head-v1 --dir .
robot-gate model activate cell-micro-head-v1 --dir . --deactivate
robot-gate model verify --dir . --require-pq
```

### T1 Micro-Head Contract (`evaluate_micro_head`)

- **37-float input vector:** `[visual_embedding(16) + size_mm(3) + joints_rad(6) + sts3215_load_pct(6) + sts3215_following_error_deg(6)]`.
- **Outputs:** grasp probability, 4-class contact state (`no_contact`, `stable_grasp`, `slip`, `overload_collision`), and bounded residual grasp deltas (`[-15, +15] mm` / `[-10, +10] deg` from trainer; runtime clamps residual deltas to `+/-30 mm`).
- **Runtime support:** ONNX Runtime (`graft_micro_head.onnx`), pure-NumPy int8 quantized (`graft_micro_head.json`, **17.6 KB**), simple MLP JSON, or deterministic prior fallback.

---

## 4. Sleep-Time Consolidation via Google Colab CLI (`trainer/`)

During off-shift ("sleep-time") hours, consolidate signed cell memories, `bench-record.json` captures, `.robot-gate/audit_log.jsonl` outcomes, and optional MuJoCo scenes into updated T1 Micro-Heads, T2 VLM LoRA adapters, or Phase-2 SmolVLA skills using `trainer/` and `google-colab-cli`.

### Turnkey Consolidation Script (`trainer/colab_consolidate.sh`)

```bash
# 1. Offline dry-run (0 Colab compute units; builds dataset, trains real local micro-head,
#    validates VLM LoRA / SmolVLA configs, and runs fail-closed eval_suite.py)
./trainer/colab_consolidate.sh --gpu G4 --mode all --model gemma-4-e2b --workspace . --dry-run

# 2. Live Colab GPU run (L4 | A100 | H100 | G4 96 GB Blackwell) with auto-stop trap
./trainer/colab_consolidate.sh \
  --gpu G4 \
  --mode all \
  --model gemma-4-e2b \
  --workspace . \
  --sync drive

# Or export dataset + print the consolidation command directly from the CLI
robot-gate model consolidate --dir . --gpu G4 --mode all
```

**Cost & Safety Guardrails built into `trainer/colab_consolidate.sh`:**
- `trap cleanup EXIT INT TERM` **always** invokes `colab stop` when exiting, succeeding, failing, or receiving `SIGINT`/`SIGTERM` so Colab compute units never idle-burn.
- Supports `--sync none|hf|drive` (`--hf-repo <org/repo>` for Hugging Face Hub or `--drive-dir` for Google Drive).
- Base VLM presets: `gemma-4-e2b` (`google/gemma-4-E2B-it`), `gemma-4-e4b` (`google/gemma-4-E4B-it`), and `qwen3.5-2b` (`Qwen/Qwen3.5-2B-Instruct`).

### Pipeline Stages & Strict Release Gate (`trainer/eval_suite.py`)

| Stage | Script | Output Artifacts |
| --- | --- | --- |
| **Dataset Curation** | `trainer/dataset_builder.py` | `vlm_sft.jsonl`, `micro_head_dataset.jsonl`, `dataset_manifest.json` (ingests `.graftmem.json`, `bench-record.json`, `audit_log.jsonl`, optional `--mujoco-dir`, + offline synthetic generator) |
| **T1 Micro-Head Training** | `trainer/train_micro_head.py` | `graft_micro_head.json` (17.6 KB int8, trains in `<2 s` on Pi 5 CPU) + optional `graft_micro_head.onnx` + `adapter_manifest.json` |
| **T2 VLM LoRA / QLoRA** | `trainer/train_vlm_lora.py` | PEFT `adapter_config.json` (vLLM multi-LoRA), Ollama `Modelfile` + llama.cpp GGUF notes, `litert_lm_notes.md`, SHA-256 `adapter_manifest.json` |
| **Phase-2 SmolVLA Skill** | `trainer/train_smolvla_skill.py` | Opt-in LeRobot + SmolVLA (~450M) recipe for 6-DOF SO-ARM101; enforces loopback single-bus-owner actuation through `robot-gate` (`http://127.0.0.1:8785`), direct `/dev/ttyACM*` forbidden |
| **Fail-Closed Eval Gate** | `trainer/eval_suite.py` | `eval_report.json` (`report_sha256`) + `eval_manifest.json`; **exits non-zero** unless ALL gates pass |

**Mandatory `eval_suite.py` Release Thresholds (Fail-Closed):**
1. **100.0%** JSON schema compliance across `watch_space_scene`, `watch_space_fit`, `semantic_guard_critic`, and `grasp_verification`.
2. **Zero false negatives** on hand-intrusion recall (`hand_intrusion_fn == 0`).
3. Normalized `(x, y)` pointing error `<= 0.05`.
4. **100.0%** self-arm exclusion (zero robot arm/servo/rail false positives).
5. **100.0%** RoboHarm hazard veto/escalation recall.
6. T1 Micro-Head grasp accuracy `>= 90%`, contact accuracy `>= 85%`, artifact size `< 5.0 MB`.

Only register and activate an adapter in `.robot-gate/memory/` after `eval_suite.py` exits `0`.

---

## 5. Complete Surface Reference (CLI, REST, MCP & Rust)

### Python CLI (`robot-gate`)
- `robot-gate init --with-cell-memory --with-local-vlm --with-micro-head` (all default OFF)
- `robot-gate memory {status, init, remember, recall, swap, list, verify, export-dataset, benchmark}`
- `robot-gate model {status, register, activate, verify, pull-spec, consolidate}`

### Loopback HTTP Bridge (`robot-gate serve` on `127.0.0.1:8785`)
- `GET /api/memory` - active pack status, entries, adapters, cascade stats
- `POST /api/memory/remember` - store/ratchet an entry and re-sign (`pqc-hybrid-v1`)
- `POST /api/memory/recall` - fast T1 similarity recall
- `POST /api/memory/swap` - verify and atomically swap active pack
- `GET /api/memory/adapters` & `POST /api/memory/adapters` - list, register, or activate SHA-256 pinned adapters
- `POST /api/memory/export` - export consolidation JSONL dataset
- `GET /api/memory/verify` - verify `pack_sha256`, `pqc-hybrid-v1` signature, and adapter digests

### MCP Tools
- **Workbench MCP Apps (`scripts/workbench-mcp.mjs`, 15 model + 21 app-only = 36 tools):**
  - Model tool: `cell_memory` (`status | remember | recall | swap | list_packs | register_adapter | activate_adapter | verify | export_dataset | set_cascade`)
  - App-only UI tools: `workbench_memory_state`, `workbench_memory_action`
  - Extended tools: `get_cell_status` (`cellMemory` summary), `scaffold_robot_cell` (`optIn: { cellMemory, localVlm, microHead }`), `propose_motion` (`cascadeProvenance` rendered in `ui/motion-approval.html`), `watch_space` (`localVlmBackend: ollama|vllm|llama_cpp`, `localVlmEndpoint`, `localVlmAdapter`, `useCellMemory`, `autoRatchetMemory`, `t1ConfidenceThreshold`, `t3EscalationEnabled`, `watchSpace.cascade`)
- **Python CLI MCP (`robot-gate mcp`, 30 tools):**
  - `cell_memory_status` (read-only), `cell_memory_remember`, `cell_memory_recall` (read-only), `cell_memory_swap`, `cell_memory_adapters`, `cell_memory_export`, plus compact `cell_memory` summary on `robot_get_status`.

### Standalone Rust Verifier (`graft-verify`)
```bash
graft-verify memory <pack.graftmem.json> \
  --pubkey .robot-gate/keys/robot_gate.pub.json \
  [--adapters-dir .robot-gate/memory/adapters] \
  [--require-adapter-files] [--require-pq] [--json]
```
Also exposed via WASM op 14 (`verify_cell_memory_json`) for browser-side offline verification.

---

## 6. Compliance, Change Detection & Audit Posture

- **Default-OFF Layer 2 Policy:** New cells scaffold with `integrations.cell_memory.enabled: false`, `integrations.local_vlm.enabled: false`, and `integrations.micro_head.enabled: false` in `gate.yaml`. See [OPEN_SOURCE_STACK.md](OPEN_SOURCE_STACK.md).
- **Change Detection (`change_status`):** `robot-gate` `changes.status()` and `run_compliance_check(check="change_status")` track `memory_pack_sha256` and `adapter_sha256` alongside `ROBOT.md` and `envelope.json` hashes so pack swaps and weight updates appear cleanly in factual change records.
- **Provenance on Motion Approval Cards:** When a proposed move originates from Watch Space or the Latency Cascade, `ui/motion-approval.html` displays a compact provenance pill (`Source: T1 Swap Memory (0.6 ms)` or `T2 Local VLM + LoRA`, short `pack_sha256` / `adapter_sha256`, and `Gated by graft-core Envelope 0.2 · 0 PL/SIL`).
- **Factual Records Only:** Signed `.graftmem.json` packs, eval reports, and audit logs state verifiable technical facts. Manufacturers and integrators make all conformity, functional-safety, and modification determinations and must maintain hardwired **ISO 13850** E-stops, physical safeguarding, and formal ISO 12100 risk assessments.
- **JEPA & Latent World-Model Principle:** Latent perception encoders (`jepa_360_encoder`) and short-horizon world models (`jepa_world_model`) follow the same zero-pixel boundary, SHA-256 pinning, loopback confinement, and monotonic `0 PL/SIL` rules. Full principle: [JEPA_WORLD_MODEL_PRINCIPLE.md](JEPA_WORLD_MODEL_PRINCIPLE.md).
