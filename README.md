# robot-gate, graft-core, and graft-verify

Open-source pre-flight boundaries, cryptographic receipts, and visual workbench tools from [Graft Robotics](https://graftrobotics.ai) for AI-driven robots.

| Folder | Role | Install / Entry |
| --- | --- | --- |
| [`robot-gate/`](robot-gate/) | Deterministic pre-flight gate, FastAPI cell bridge (`:8785`), signed Cell Swap Memory (`graft.cell_memory/0.1`), Graft Bench recorder, and evidence pack generator (`compliance-pack`). | `uvx robot-gate bench --open` |
| [`graft-core/`](graft-core/) | Optional Rust PyO3 swept-path collision kernel and record verifier (pure-Python parity fallback when absent). | `uvx --with graft-core robot-gate ...` |
| [`graft-verify/`](graft-verify/) | Offline Rust verifier for cell passports, `graft.cell_memory/0.1` packs (`graft-verify memory`), SHA-256 audit chains, and optional RCAN signer keys. | Rust crate |
| [`trainer/`](trainer/) | Opt-in sleep-time consolidation pipeline (T1 `<5 MB` int8/ONNX micro-head, T2 VLM LoRA, Phase-2 SmolVLA, fail-closed eval gate, Google Colab CLI `colab_consolidate.sh`, Pi 5 cascade benchmark). | `./trainer/colab_consolidate.sh --dry-run` |
| [`ios/GraftEyeKit/`](ios/GraftEyeKit/) | Zero-dependency iOS 17+ SwiftPM ARKit LiDAR + QR pairing library wrapped by [`ios/GraftEye/`](ios/GraftEye/) (`:8788`/`:8789`). | SwiftPM / Xcode |

SO-ARM101 bring-up guide: <https://graftrobotics.ai/start/>. Interactive agent setup: <https://graftrobotics.ai/connect/>.

## Quick start: set up, check, maintain

```bash
uv tool install "robot-gate[robot]"
robot-gate setup --dir ~/cell     # guided 6-stage setup: signed ROBOT.md, serial pin, stop means, baseline, service
robot-gate phone pair             # scan the QR, type the 6 digits the phone shows
robot-gate go-live                # checklist; does what it can, says what is left
```

Day-to-day maintenance:

```bash
robot-gate status --dir ~/cell    # one-screen read-only status (gate, service, signature, changes, phone, next step)
robot-gate change --dir ~/cell    # record what changed after an edit or part swap
robot-gate upgrade --dir ~/cell   # repeatable in-place upgrade (detects service, refuses while armed, checks health)
```

`setup` is idempotent and walks through what is missing (or runs read-only with `--check` / `--json`). You can still run `robot-gate init --dir ~/cell` and `robot-gate install-systemd --user-unit --dir ~/cell --now` individually whenever you want direct control.

`init` makes a signed cell in L0 (motors locked) and prints the next line. `install-systemd --user-unit --now` writes `~/.config/systemd/user/robot-gate.service`, which runs the gate as you on `127.0.0.1:8785`, and starts it.

`robot-gate phone pair` is for a person at the robot. Its terminal check stops mistakes, not a hostile agent running as the same user: only a separate gate user stops that ([docs/GATE_HOST_HARDENING.md](docs/GATE_HOST_HARDENING.md)). It turns the phone link on if it is off, draws a pairing QR that works once, for 2 minutes, and asks for the match code: the 6 digits the phone shows after it scans. When they match, the gate pins that phone's key in `ROBOT.md` as an approver. Pairing a phone lets the device in and approves nothing.

`robot-gate go-live` prints the checklist before a real move, does what a command can do, then lists what is left on the phone, such as the signed E-stop statement. It turns the phone link on, records the rest pose and runs the live check when you say the arm is ready. Without a terminal it only reads.

The phone link is robot-gate's own HTTPS listener for paired phones on this network (port 8795). It forwards an exact list of routes to the gate on `127.0.0.1` and nothing else. A software HOLD from a phone always goes through. Software HOLD (0 PL/SIL). Use the red E-stop for emergencies. Full guide: [robot-gate/README.md](robot-gate/README.md#phone-link).

Agents engage a HOLD; people release it. Any agent, MCP tool or phone can put a HOLD on at once. Only a person at the robot releases it: `robot-gate hold release --dir <cell>` in a terminal there (it refuses in an AI agent session and never prints the clear token), or Release in the Cell Console with the clear token they type. No Workbench or Python MCP tool releases a HOLD or reads the clear token. The Workbench's HOLD button only checks whether the gate has recorded that person's release, and follows it.

## Workbench MCP Apps (v0.6.1+)

`scripts/workbench-mcp.mjs` exposes **38 MCP tools** (**16 model + 22 app-only**, including `open_demo_stage`, `app_demo_stage_action`, `cell_memory`, `watch_space`, `workbench_memory_state`, and `workbench_memory_action`) and 4 strict-CSP interactive HTML views (`io.modelcontextprotocol/ui` + `openai/outputTemplate`) over **stdio** or opt-in **Streamable HTTP (`--http :8790`)**:

- **Focused DuckOps Multi-Robot Demo Stage (`open_demo_stage` & Workbench `Demo` tab):** Lightweight (~24 KB) dual-bridge (`SEP-1865` + `window.openai`) presentation card pairing Pollen MicroDuck + swappable primary arms (`YAM`, `SO-ARM101`, `UR5e`, `FR3`), Envelope 0.3 `ZoneLease`, `ticket-1` `SensorFabric`, live **Anthropic Claude** / **OpenAI GPT** / **Ollama** / offline rule planner switching, Hallucination Guard testing, and `.robot-gate/sim_handoff.json` MuJoCo Studio sync (`0 PL/SIL`). Full guide: [docs/OPENAI_AND_ANTHROPIC_INTEROP.md](docs/OPENAI_AND_ANTHROPIC_INTEROP.md).

- **3 Progressive Modes + 2D/3D Viewports:** Switch between **Guided** (plain-English beginner goals + compact Cell Memory status strip), **Operator** (focused swept-path cockpit + compact drawers + Latency Cascade bar), and **Engineer** (bounds editor, ML-DSA-65 + Ed25519 charter, signed `.graftmem.json` pack & SHA-256 adapter manager, SHA-256 receipts, compliance, full servo telemetry) across **2D Ortho** and **3D World Mesh**.
- **4-Tier Latency & Memory Cascade + JEPA World-Model Principle (Strictly Opt-In, `0 PL/SIL`):** Resolves recurring tabletop objects, grasp priors, and hazard vetoes at sub-millisecond CPU speed via signed `.graftmem.json` Cell Swap Memory (`graft.cell_memory/0.1`, `pqc-hybrid-v1` ML-DSA-65 + Ed25519 across Python, Node.js, and Rust `graft-verify`), a `17.6 KB` int8/ONNX T1 Micro-Head, and opt-in SHA-256 pinned loopback JEPA adapters (`jepa_world_model`, `jepa_360_encoder`, backend `jepa_sidecar`) that pass only compact zero-pixel facts (`<= 4096 B`) across the decision boundary before escalating on misses to loopback-only T2 VLMs (Ollama `:11434`, vLLM multi-LoRA `:8000`, llama.cpp `:8081`) or opt-in T3 Frontier, with Google Colab CLI sleep-time consolidation (`trainer/colab_consolidate.sh`). Measured on Raspberry Pi 5 CPU (500 runs): **T0 Gate `0.0189 ms`**, **T1 Swap Memory `0.0612 ms`** (`0.609 ms` live MCP hit), **T1 Micro-Head `0.0681 ms`**. Full guides: [docs/CELL_MEMORY_AND_MODELS.md](docs/CELL_MEMORY_AND_MODELS.md) and [docs/JEPA_WORLD_MODEL_PRINCIPLE.md](docs/JEPA_WORLD_MODEL_PRINCIPLE.md).
- **Active iPhone Pro LiDAR & Side Cam (`:8788`/`:8789`, `graft.lidar_sensor/0.1`):** Streams RGB + ToF depth + 6-DoF ARKit stand pose via `GraftEyeKit` / Safari for side-profile marks, 2-point metric gap measurement, and `[iPHONE]`/`[LiDAR]` Watch Space participation (`0 PL/SIL` visual/depth reference only).
- **Even Realities G2 + R1 Ring Standalone Hub Plugin (`even-hub/`, `ai.graftrobotics.graftassist` v0.2.0):** Official `@evenrealities/even_hub_sdk` `0.0.16` monochrome 576x288 G2 HUD and `.ehpk` package (`even-hub/release/graft-assist.ehpk`) turning Even G2 glasses + R1 Ring into a standalone, hands-free robot, Microduck, and ShopSwarm fleet controller (**0 PL/SIL**). Features a native Even OS `ListContainerProperty` Home Hub, local G2 + phone Voice Command console (Priority-0 STOP/HOLD override, PCM audio meter, speaker role, one-tap phrases), optional G2 IMU head-nod + `>= 1.0 s` R1 Ring two-step confirmation for armed Microduck and arm execution, ShopSwarm fleet dispatch + Scoped Segment HOLD, wearing-aware Watch Space Autonomy Runner deadman heartbeat (`isWearing=false` pauses heartbeats so `robot-gate` fails closed), Pollen Microduck Qwiic MLX90640 110-deg thermal radar + ToF fusion + 7.0 V servo-rail guard + standing `robot.stop` HOLD, offline 4-robot Fleet Simulator, and zero-cloud HearAura hard-of-hearing cards + local-LAN captions. Build and submission guide: [even-hub/README.md](even-hub/README.md) and [even-hub/STORE_LISTING.md](even-hub/STORE_LISTING.md).
- **Live STS3215 Servo Load & Contact-Resistance Sensing:** Surfaces per-servo load %, following error, and contact/grasp resistance heuristics in Workbench and MCP telemetry (**0 PL/SIL** software sensing; never replaces hardware torque limits or a physical E-stop).
- **Single-Bus-Owner Composition (Strictly Opt-In):** `robot-gate` (`:8785`) always owns physical servo actuation. When Google's `robotics` plugin or MuJoCo Studio is present, Graft reuses it strictly for perception, calibration, planning, and simulation rehearsal via `.robot-gate/sim_handoff.json`.

## Open-Source Stack (Offline Core + Strictly Opt-In Layers)

Every cell starts offline in read-only **`L0_OBSERVE`** mode on the open-source core (**`bounded-embodiment`** Envelope 0.2 + RFC 8785 JCS + `pqc-hybrid-v1` (ML-DSA-65 + Ed25519), **`ROBOT.md/1.1`**, **`graft-core`**, **`graft-verify`**) with local keys, **0 MB ML weight bloat**, and zero forced network calls. Higher-level Layer 2 integrations (**`robot-md-gateway`**, **`robot-md`**, **`RCAN`**, **`RRF`**, **`castor-hal`**, **`cell_memory`**, **`local_vlm`**, **`micro_head`**) default to `enabled: false` in `gate.yaml` and are strictly opt-in.

```bash
robot-gate stack --dir .                 # Inspect active core + opt-in status offline
uv tool install "robot-gate[gateway]"    # Optional: robot-md-gateway (:8080)
uv tool install "robot-gate[rcan]"       # Optional: RCAN signer key-set support
uv tool install "robot-gate[hal]"        # Optional: castor-hal (Serial / CAN / ROS 2)
uv tool install "robot-gate[memory]"     # Optional: numpy + onnxruntime for T1 embedder & micro-head
uv tool install "robot-gate[vlm]"        # Optional: httpx + Pillow for T2 loopback VLM critic
uv tool install "robot-gate[stack]"      # Optional: server + robot-md + rcan bundle
```

Full two-layer architecture and `gate.yaml` schema: [docs/OPEN_SOURCE_STACK.md](docs/OPEN_SOURCE_STACK.md). 4-tier Latency Cascade, signed `.graftmem.json` swap packs, and Colab consolidation: [docs/CELL_MEMORY_AND_MODELS.md](docs/CELL_MEMORY_AND_MODELS.md). Latent world-model perception and zero-pixel boundary principle: [docs/JEPA_WORLD_MODEL_PRINCIPLE.md](docs/JEPA_WORLD_MODEL_PRINCIPLE.md).

## Try It: Graft Bench

```bash
uvx robot-gate bench --open
```

Runs a zero-hardware 6-move desk-arm demo (4 allowed, 2 denied for workspace/keep-out breaches), records connected cameras, and signs one `bench-record.json` with ML-DSA-65 (FIPS 204) and Ed25519 (both must verify), verifiable offline via `robot-gate bench --verify <folder>`.

![Graft Bench running the demo: four moves allowed, two denied, an iPhone recording](docs/graft-bench.png)

Wrap your own robot scripts locally (add `--lan` for trusted-LAN phone filming; keep a hardwired **ISO 13850** E-stop in reach):

```bash
robot-gate bench --lan --camera /dev/video0 \
  --check "python scripts/my_check.py --read-only --out {out}/check" \
  --run   "python scripts/my_run.py --out {out}/run"
```

## Connect an AI Client

- **OpenAI Codex CLI / Responses API / ChatGPT Apps:** `node scripts/install-openai-codex.mjs` (`--write` to merge `~/.codex/config.toml` with backup), or start Streamable HTTP MCP via `node scripts/workbench-mcp.mjs --http --port 8790`. Full guide: [docs/OPENAI_AND_ANTHROPIC_INTEROP.md](docs/OPENAI_AND_ANTHROPIC_INTEROP.md).
- **Claude Code Plugin:** `/plugin marketplace add craigm26/robot-gate` then `/plugin install graft-robotics@graft-robotics` (registers `.mcp.json`, `hooks/claude-hooks.json`, **7 skills**, `cell-auditor`, and **7 slash commands**: `/graft-robotics:setup-cell`, `operate`, `preflight`, `diagnose`, `compliance`, `memory`, `hold`).
- **Claude Desktop:** `node scripts/install-claude-desktop.mjs` (`--write` to merge with backup). Full Claude guide: [docs/CLAUDE_DESKTOP.md](docs/CLAUDE_DESKTOP.md).
- **Antigravity Plugin:** [`.antigravity-plugin/plugin.json`](.antigravity-plugin/plugin.json), [`mcp_config.json`](mcp_config.json), [`hooks.json`](hooks.json).
- **Gemini CLI Extension:** [`gemini-extension.json`](gemini-extension.json) and [`GEMINI.md`](GEMINI.md).

## Safety Boundary (What This Is Not)

Software only, claiming **0 PL/SIL** functional-safety credit. Cell Swap Memory, Micro-Heads, Local VLMs/LoRA adapters, SmolVLA skills, and `robot-gate` never widen `ROBOT.md` / Envelope 0.2 bounds, never override a deterministic `DENY`, and never make a robot safe, approved, or compliant. Keep a hardwired **ISO 13850** emergency stop within reach whenever hardware has power, and complete your own hardware safety and ISO 12100 risk assessment. Records state verifiable facts; manufacturers and integrators make all conformity determinations.

## Tests & Licence

```bash
cd robot-gate && uv run --all-extras --with graft-core pytest -q
pytest trainer/tests/test_trainer.py -q
cd graft-core && cargo test
cd graft-verify && cargo test
node --test scripts/tests/*.test.mjs && node scripts/validate-plugin.mjs && node scripts/validate-claude-plugin.mjs && node scripts/validate-oss-parity.mjs
```

Apache-2.0 ([LICENSE](LICENSE)) · Contact: support@graftrobotics.ai
