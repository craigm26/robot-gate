# Graft Robotics for Claude Code & Claude Desktop (Anthropic)

Connect Anthropic Claude Code or Claude Desktop to the Graft Robotics Workbench MCP Apps server (`scripts/workbench-mcp.mjs`, **15 model + 21 app-only = 36 MCP tools**) for 2D/3D swept-path pre-flight collision checks, the 4-tier Latency & Memory Cascade (signed `.graftmem.json` Cell Swap Memory + SHA-256 pinned adjustable weights), Watch Space standing orders, active iPhone Pro LiDAR sensing, `ROBOT.md` cells signed with ML-DSA-65 and Ed25519, and offline compliance tooling.

> **Safety Boundary (`0 PL/SIL`):** Every session and newly scaffolded cell starts in read-only **`L0_OBSERVE`** mode (motors locked). All software checks, hooks, signatures, Cell Swap Memory packs, Micro-Heads, Local VLMs/LoRA adapters, LiDAR depth, servo load sensing, and `software_hold` carry **0 PL/SIL** functional-safety credit, never widen `ROBOT.md` / Envelope 0.2 bounds or override deterministic `DENY`, and never replace a dedicated hardware safety controller, physical guarding, or a hardwired **ISO 13850** Emergency Stop (E-stop) within reach.

## Prerequisites

- **Node.js 20+** (`node --version`)
- Optional for Python CLI/bridge commands (`robot-gate serve`, `verify`, compliance bundles): **[uv](https://docs.astral.sh/uv/)** (`uvx --from "robot-gate>=0.5.3" robot-gate ...`)

## 1. Claude Code Plugin (Recommended)

Registers the `graft-robotics` MCP Apps server (`.mcp.json`), SessionStart/PreToolUse safety hooks (`hooks/claude-hooks.json`), **8 robotics skills** (`skills/`), read-only `cell-auditor` agent (`agents/`), and **8 slash commands** (`commands/`):

```bash
# Direct one-command public install (Claude Code v2.1.337+)
claude plugin install craigm26/robot-gate

# Or inside an active Claude Code session via marketplace
/plugin marketplace add craigm26/robot-gate
/plugin install graft-robotics@graft-robotics
```

Local clone alternative: `claude --plugin-dir /path/to/robot-gate`.

### Surface Matrix: MCP Tools vs Interactive SEP-1865 MCP Apps

| Client Surface | Interactive 2D/3D MCP Apps (`ui://`) | Tools, Hooks, Skills, Commands | Shared Default/Last Cell Profile |
| --- | --- | --- | --- |
| **Claude Desktop** (macOS / Windows / Linux) | Yes: renders `workbench.html`, `motion-approval.html`, and `cell-scaffolder.html` inline via SEP-1865 (`io.modelcontextprotocol/ui`) | 36 MCP tools (15 model + 21 app-only) | Yes (`~/.config/graft-robotics/cell-profile.json`) |
| **Claude Code CLI** (terminal) | Terminal host (text summaries only; no iframe UI) | 15 model tools, 8 skills, 8 slash commands, `cell-auditor`, `SessionStart` + `PreToolUse` hooks | Yes (`~/.config/graft-robotics/cell-profile.json`) |
| **Antigravity IDE** | Yes: side pane, global entrypoint, and inline cards | 36 MCP tools, hooks, 8 skills, `cell-auditor` | Yes (`~/.config/graft-robotics/cell-profile.json`) |

Returning operators automatically resume their live connected `:8785` cell, pinned profile default, or last connected cell instead of falling back to `demo-arm` (only brand-new users with zero signed cells start in `demo-arm`).

### Included Slash Commands

| Command | Purpose |
| --- | --- |
| `/graft-robotics:setup-cell` | Scan local arms/cameras/iPhone LiDAR and scaffold a signed `L0_OBSERVE` cell (ML-DSA-65 + Ed25519) |
| `/graft-robotics:operate` | Run a plain-English goal (look, nudge, pick, place, Watch Space, or MuJoCo sim rehearsal) |
| `/graft-robotics:assist` | Run the HearAura x Graft Robotics no-implant assistive workflow (`hearaura.app/graft`, `hearaura://graft`, iOS/macOS/Vision Pro/OpenGlasses) |
| `/graft-robotics:preflight` | Run a zero-IK 5-stage swept-path and joint-stop preview (`propose_motion`) |
| `/graft-robotics:diagnose` | Strictly read-only `L0_OBSERVE` hardware, camera/LiDAR, servo load, signature, and fault check |
| `/graft-robotics:compliance` | Run ISO 10218:2025, Annex M 29-region contact, SPOC, CRA, and EU 2023/1230 checks/exports |
| `/graft-robotics:memory` | Inspect/swap signed `.graftmem.json` Cell Memory packs, pin LoRA/ONNX adapters, configure T2 loopback VLM, or export Colab consolidation datasets |
| `/graft-robotics:hold` | Immediately engage software HOLD (`0 PL/SIL`; not an **ISO 13850** E-stop) |

## 2. Claude Code CLI (`claude mcp add`)

Add the MCP server directly without the full plugin bundle:

```bash
claude mcp add graft-robotics \
  -e GRAFT_CELL_URL=http://127.0.0.1:8785 \
  -e GRAFT_GATEWAY_URL=http://127.0.0.1:8080 \
  -e GRAFT_LIDAR_URL=http://127.0.0.1:8788 \
  -- node /path/to/robot-gate/scripts/workbench-mcp.mjs
```

Optional headless Python CLI MCP server (**30 tools**, including `robot_scaffold_cell`, `robot_handover`, `robot_dry_run_plan`, `robot_execute_plan`, and `cell_memory_*`):

```bash
claude mcp add robot-gate -- uvx --from "robot-gate>=0.5.3" robot-gate mcp --dir .
```

> **Hash-pairing rule:** Never cross-pair plan hashes between servers (`propose_motion` <-> `execute_verified_motion`; `robot_dry_run_plan` <-> `robot_execute_plan`).

## 3. Claude Desktop (`claude_desktop_config.json`)

**Automated installer (recommended):**

```bash
node scripts/install-claude-desktop.mjs          # Dry-run preview (no files modified)
node scripts/install-claude-desktop.mjs --write  # Merge into config with timestamped backup
```

Restart Claude Desktop after writing.

**Manual OS config paths:**
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "graft-robotics": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/TO/robot-gate/scripts/workbench-mcp.mjs"],
      "env": {
        "GRAFT_CELL_URL": "http://127.0.0.1:8785",
        "GRAFT_GATEWAY_URL": "http://127.0.0.1:8080",
        "GRAFT_LIDAR_URL": "http://127.0.0.1:8788"
      }
    }
  }
}
```

Set `"GRAFT_WORKSPACE_DIR": "/ABSOLUTE/PATH/TO/ROBOT-CELL"` in `env` to pin a default cell folder.

## 4. MCP Apps Interactive UI (`io.modelcontextprotocol/ui`)

Serves 3 strict-CSP interactive HTML apps (`text/html;profile=mcp-app`, zero external network loads):

| MCP App URI | Triggered By | Purpose |
| --- | --- | --- |
| `ui://graft-robotics/workbench.html` | `open_workbench`, `open_charter_viewer` | 3 modes (**Guided** / **Operator** / **Engineer**), **2D Ortho** & **3D World Mesh**, **Memory & Weights (Latency Cascade)** drawer (`.graftmem.json` swap packs, `pqc-hybrid-v1` badges, SHA-256 pinned LoRA/ONNX adapters, Ollama/vLLM/llama.cpp switcher, Colab G4/H100 export), Watch Space (`watch_space`), iPhone Pro LiDAR Side Cam PiP + 2-point gap measure, STS3215 servo load strip (`0 PL/SIL`), Bounds Tighten/Widen auto-re-sign editor, signed Charter, Receipts, Bench cameras/chat/marks |
| `ui://graft-robotics/motion-approval.html` | `propose_motion` | Inline 5-stage swept-path Motion Approval card with multi-link posture transition, cascade provenance pill (`T1 Swap Memory` / `T2 Local VLM + LoRA` / `T3 Frontier`, short pack/adapter SHA-256, `Gated by graft-core Envelope 0.2 · 0 PL/SIL`), clearance (mm), colliding link, `planHash`, and `L0_OBSERVE` / armed badges |
| `ui://graft-robotics/cell-scaffolder.html` | `scaffold_robot_cell` | Interactive preset selector across 28 robot embodiments with optional `mountHeightMm`, strictly opt-in Layer 2 checkboxes for Cell Swap Memory (T1) and Local VLM / Adapter (T2), and one-click signing (ML-DSA-65 + Ed25519) |

Starter prompts (zero hardware required, read-only `L0_OBSERVE`):
1. `Open the Graft Robotics Workbench and scan for connected arms, cameras, or iPhone LiDAR.`
2. `Preview a safe move to the Ready pose and check for obstacle collisions.`
3. `Run a compliance summary check on my robot cell.`

## 5. Bridging to Live Hardware & Sensors

Run on the robot host with direct line-of-sight and a hardwired **ISO 13850** E-stop in reach:

```bash
# Core cell bridge (:8785, single actuator bus owner)
uvx --from "robot-gate>=0.5.3" robot-gate serve --host 127.0.0.1 --port 8785

# Optional iPhone Pro LiDAR / Side Cam bridge (:8788/:8789, graft.lidar_sensor/0.1, GraftEyeKit)
node scripts/lidar-sensor-bridge.mjs --host 0.0.0.0 --port 8788 --https-port 8789

# Strictly opt-in loopback bearer gateway (:8080)
./gateway/start-gateway.sh

# Optional LAN bench observation viewer (0 PL/SIL; never replaces physical presence or ISO 13850 E-stop)
uvx --from "robot-gate>=0.5.3" robot-gate bench --open --lan

# Optional Tier-2 local loopback VLM backends (strictly opt-in, 127.0.0.1 only, 0 PL/SIL):
#   Ollama (:11434, default gemma4:e2b), vLLM multi-LoRA (:8000), llama.cpp (:8081)
robot-gate model pull-spec --backend ollama --model gemma4:e2b
```

Full 4-tier Latency & Memory Cascade, signed `.graftmem.json` swap packs, and Google Colab CLI sleep-time consolidation guide: [docs/CELL_MEMORY_AND_MODELS.md](CELL_MEMORY_AND_MODELS.md).
