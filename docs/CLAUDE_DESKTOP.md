# Graft Robotics for Claude Code & Claude Desktop (Anthropic)

Connect Anthropic Claude Code and Claude Desktop to the Graft Robotics Workbench MCP Apps server (`scripts/workbench-mcp.mjs`) for deterministic swept-path and whole-arm pre-flight collision checks, `ROBOT.md` cells signed with ML-DSA-65 and Ed25519, and offline compliance tooling.

> **Safety Boundary (0 PL/SIL):** Every session and newly scaffolded cell starts in read-only **`L0_OBSERVE`** mode (motors locked). All software checks, hooks, signatures, and `software_hold` carry **0 PL/SIL** functional-safety credit and never replace a dedicated hardware safety controller, physical guarding, or a hardwired **ISO 13850** Emergency Stop (E-stop) within reach.

## Prerequisites

- **Node.js 20+** (`node --version`)
- Optional for Python CLI/bridge commands (`robot-gate serve`, `robot-gate verify`, compliance bundles): **[uv](https://docs.astral.sh/uv/)** (`uvx --from "robot-gate>=0.5.1" robot-gate ...`)

---

## 1. Claude Code Plugin (Recommended)

Install the official self-hosted Graft Robotics plugin directly inside Claude Code. This registers the `graft-robotics` MCP Apps server (`.mcp.json`), SessionStart and PreToolUse safety hooks (`hooks/claude-hooks.json`), 5 robotics skills (`skills/`), the read-only `cell-auditor` agent (`agents/`), and 5 slash commands (`commands/`).

Run these two commands in Claude Code:

```text
/plugin marketplace add craigm26/robot-gate
/plugin install graft-robotics@graft-robotics
```

### Included Slash Commands

| Command | Purpose |
| --- | --- |
| `/graft-robotics:setup-cell` | Scan local USB arms/cameras and scaffold a signed `L0_OBSERVE` cell (ML-DSA-65 + Ed25519) |
| `/graft-robotics:preflight` | Run a 5-stage swept-path and whole-arm link collision preview (`propose_motion`) |
| `/graft-robotics:diagnose` | Strictly read-only `L0_OBSERVE` hardware, bridge, signature, and fault check |
| `/graft-robotics:compliance` | Run ISO 10218:2025, Annex M 29-region contact, SPOC, CRA, and EU 2023/1230 checks/exports |
| `/graft-robotics:hold` | Immediately engage software HOLD (0 PL/SIL; not an ISO 13850 E-stop) |

### Local Development / Clone Install

If you cloned this repository locally:

```bash
git clone https://github.com/craigm26/robot-gate.git
```

In Claude Code, point the marketplace at your local checkout or launch Claude Code with `--plugin-dir`:

```bash
claude --plugin-dir /path/to/robot-gate
```

---

## 2. Claude Code CLI (`claude mcp add`)

If you only want the MCP server without installing the full plugin bundle, add it directly with the Claude Code CLI (replace `/path/to/robot-gate` with your local clone path):

```bash
claude mcp add graft-robotics \
  -e GRAFT_CELL_URL=http://127.0.0.1:8785 \
  -e GRAFT_GATEWAY_URL=http://127.0.0.1:8080 \
  -- node /path/to/robot-gate/scripts/workbench-mcp.mjs
```

### Optional: Add the Python `robot-gate` MCP Server

To also expose the headless Python CLI MCP tools (`robot_scaffold_cell`, `robot_dry_run_plan`, `robot_execute_plan`):

```bash
claude mcp add robot-gate -- uvx --from "robot-gate>=0.5.1" robot-gate mcp --dir .
```

> **Pairing rule:** Never cross-pair plan hashes between servers. Pair `propose_motion` only with `execute_verified_motion` (`graft-robotics`), and pair `robot_dry_run_plan` only with `robot_execute_plan` (`robot-gate`).

---

## 3. Claude Desktop (`claude_desktop_config.json`)

### Option A: Automated Installer Script (Recommended)

Run the zero-dependency installer from your local `robot-gate` clone. It defaults to `--dry-run` (prints the detected config path, JSON snippet, and Claude Code commands without modifying any files):

```bash
# Preview only (no files modified)
node scripts/install-claude-desktop.mjs

# Write/merge graft-robotics into claude_desktop_config.json (creates a timestamped backup first)
node scripts/install-claude-desktop.mjs --write
```

Restart Claude Desktop after writing the configuration.

### Option B: Manual Configuration by OS

Edit your `claude_desktop_config.json` at the path for your operating system:

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

Add `graft-robotics` under `mcpServers` (replace `/ABSOLUTE/PATH/TO/robot-gate` with your actual clone path; on Windows use forward slashes or escaped backslashes such as `C:/Users/you/robot-gate/scripts/workbench-mcp.mjs`):

```json
{
  "mcpServers": {
    "graft-robotics": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/robot-gate/scripts/workbench-mcp.mjs"
      ],
      "env": {
        "GRAFT_CELL_URL": "http://127.0.0.1:8785",
        "GRAFT_GATEWAY_URL": "http://127.0.0.1:8080"
      }
    }
  }
}
```

You can also set `"GRAFT_WORKSPACE_DIR": "/ABSOLUTE/PATH/TO/YOUR/ROBOT-CELL"` in `env` if you want Claude Desktop to default to a specific robot cell folder on launch.

---

## 4. Claude MCP Apps Interactive UI (`io.modelcontextprotocol/ui`)

`scripts/workbench-mcp.mjs` implements the MCP Apps UI extension (`io.modelcontextprotocol/ui`) and serves three strict-CSP interactive HTML views (`text/html;profile=mcp-app`) with zero external network dependencies:

| MCP App Resource URI | Triggered By | Purpose |
| --- | --- | --- |
| `ui://graft-robotics/workbench.html` | `open_workbench`, `open_charter_viewer` | Swept-path 2D XY/XZ cockpit, whole-arm link collision overlay, bounds editor with Tighten/Widen auto-re-signing, signed `ROBOT.md` charter viewer, audit ledger, Bench hardware/camera monitor, a chat panel (`workbench_say`) and camera scene marks (`get_scene_marks`, `annotate_scene`; information only) |
| `ui://graft-robotics/motion-approval.html` | `propose_motion` | Inline 5-stage pre-flight Motion Approval card with clearance margins (mm), colliding link highlight, `planHash`, and `L0_OBSERVE` / live arming indicators |
| `ui://graft-robotics/cell-scaffolder.html` | `scaffold_robot_cell` | Interactive preset selector across 28 robot, cobot, CNC, mobile, humanoid, and agricultural embodiments with one-click signing (ML-DSA-65 + Ed25519) |

Try these first prompts in Claude Code or Claude Desktop (zero hardware required; starts safely in read-only `L0_OBSERVE` mode):

1. `Open the Graft Robotics Workbench and scan for connected arms or cameras.`
2. `Preview a safe move to the Ready pose and check for obstacle collisions.`
3. `Run a compliance summary check on my robot cell.`

---

## 5. Bridging to Live Hardware

When you are ready to connect a verified local cell to live hardware on the robot host (with direct line-of-sight supervision and a hardwired **ISO 13850** E-stop in reach):

1. Start the local `robot-gate` bridge on loopback `:8785`:
   ```bash
   uvx --from "robot-gate>=0.5.1" robot-gate serve --host 127.0.0.1 --port 8785
   ```
2. Start the bearer-authenticated gateway on loopback `:8080` from your scaffolded cell directory:
   ```bash
   ./gateway/start-gateway.sh
   ```
3. Optional LAN bench viewer for phone camera observation and signed evidence packs (trusted LAN only; **0 PL/SIL** observation tool, never a substitute for physical line-of-sight or an **ISO 13850** E-stop):
   ```bash
   uvx --from "robot-gate>=0.5.1" robot-gate bench --open --lan
   ```
