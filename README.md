# robot-gate, graft-core, and graft-verify

Open-source pre-flight boundaries, cryptographic receipts, and visual workbench tools from [Graft Robotics](https://graftrobotics.ai) for AI-driven robots.

| Folder | Role | Install / Entry |
| --- | --- | --- |
| [`robot-gate/`](robot-gate/) | Deterministic pre-flight gate, FastAPI cell bridge (`:8785`), Graft Bench recorder, and compliance pack generator. | `uvx robot-gate bench --open` |
| [`graft-core/`](graft-core/) | Optional Rust PyO3 swept-path collision kernel and record verifier (pure-Python parity fallback when absent). | `uvx --with graft-core robot-gate ...` |
| [`graft-verify/`](graft-verify/) | Offline Rust verifier for cell passports, SHA-256 audit chains, and optional RCAN signer keys. | Rust crate |
| [`ios/GraftEyeKit/`](ios/GraftEyeKit/) | Zero-dependency iOS 17+ SwiftPM ARKit LiDAR + QR pairing library wrapped by [`ios/GraftEye/`](ios/GraftEye/) (`:8788`/`:8789`). | SwiftPM / Xcode |

SO-ARM101 bring-up guide: <https://graftrobotics.ai/start/>. Interactive agent setup: <https://graftrobotics.ai/connect/>.

## Workbench MCP Apps (v0.6.1+)

`scripts/workbench-mcp.mjs` exposes **33 MCP tools** (**14 model + 19 app-only**, including `watch_space`) and 3 strict-CSP interactive HTML views (`io.modelcontextprotocol/ui`):

- **3 Progressive Modes + 2D/3D Viewports:** Switch between **Guided** (plain-English beginner goals), **Operator** (focused swept-path cockpit + compact drawers), and **Engineer** (bounds editor, ML-DSA-65 + Ed25519 charter, SHA-256 receipts, compliance, full servo telemetry) across **2D Ortho** and **3D World Mesh**.
- **Active iPhone Pro LiDAR & Side Cam (`:8788`/`:8789`, `graft.lidar_sensor/0.1`):** Streams RGB + ToF depth + 6-DoF ARKit stand pose via `GraftEyeKit` / Safari for side-profile marks, 2-point metric gap measurement, and `[iPHONE]`/`[LiDAR]` Watch Space participation (`0 PL/SIL` visual/depth reference only).
- **Live STS3215 Servo Load & Contact-Resistance Sensing:** Surfaces per-servo load %, following error, and contact/grasp resistance heuristics in Workbench and MCP telemetry (**0 PL/SIL** software sensing; never replaces hardware torque limits or a physical E-stop).
- **Single-Bus-Owner Composition (Strictly Opt-In):** `robot-gate` (`:8785`) always owns physical servo actuation. When Google's `robotics` plugin or MuJoCo Studio is present, Graft reuses it strictly for perception, calibration, planning, and simulation rehearsal via `.robot-gate/sim_handoff.json`.

## Open-Source Stack (Offline Core + Strictly Opt-In Layers)

Every cell starts offline in read-only **`L0_OBSERVE`** mode on the open-source core (**`bounded-embodiment`** Envelope 0.2 + RFC 8785 JCS + `pqc-hybrid-v1` (ML-DSA-65 + Ed25519), **`ROBOT.md/1.1`**, **`graft-core`**, **`graft-verify`**) with local keys and zero forced network calls. Higher-level layers (**`robot-md-gateway`**, **`robot-md`**, **`RCAN`**, **`RRF`**, **`castor-hal`**) default to `enabled: false` in `gate.yaml` and are strictly opt-in.

```bash
robot-gate stack --dir .                 # Inspect active core + opt-in status offline
uv tool install "robot-gate[gateway]"    # Optional: robot-md-gateway (:8080)
uv tool install "robot-gate[rcan]"       # Optional: RCAN signer key-set support
uv tool install "robot-gate[hal]"        # Optional: castor-hal (Serial / CAN / ROS 2)
uv tool install "robot-gate[stack]"      # Optional: server + robot-md + rcan bundle
```

Full two-layer architecture and `gate.yaml` schema: [docs/OPEN_SOURCE_STACK.md](docs/OPEN_SOURCE_STACK.md).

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

- **Claude Code Plugin:** `/plugin marketplace add craigm26/robot-gate` then `/plugin install graft-robotics@graft-robotics` (registers `.mcp.json`, `hooks/claude-hooks.json`, 6 skills, `cell-auditor`, and 6 slash commands: `/graft-robotics:setup-cell`, `operate`, `preflight`, `diagnose`, `compliance`, `hold`).
- **Claude Desktop:** `node scripts/install-claude-desktop.mjs` (`--write` to merge with backup). Full Claude guide: [docs/CLAUDE_DESKTOP.md](docs/CLAUDE_DESKTOP.md).
- **Antigravity Plugin:** [`.antigravity-plugin/plugin.json`](.antigravity-plugin/plugin.json), [`mcp_config.json`](mcp_config.json), [`hooks.json`](hooks.json).
- **Gemini CLI Extension:** [`gemini-extension.json`](gemini-extension.json) and [`GEMINI.md`](GEMINI.md).

## Safety Boundary (What This Is Not)

Software only, claiming **0 PL/SIL** functional-safety credit. It does not make a robot safe, approved, or compliant. Keep a hardwired **ISO 13850** emergency stop within reach whenever hardware has power, and complete your own hardware safety and ISO 12100 risk assessment. Records state verifiable facts; manufacturers and integrators make all conformity determinations.

## Tests & Licence

```bash
cd robot-gate && uv run --all-extras --with graft-core pytest -q
cd graft-core && cargo test
cd graft-verify && cargo test
node scripts/validate-plugin.mjs && node scripts/validate-claude-plugin.mjs && node scripts/validate-oss-parity.mjs
```

Apache-2.0 ([LICENSE](LICENSE)) · Contact: support@graftrobotics.ai
