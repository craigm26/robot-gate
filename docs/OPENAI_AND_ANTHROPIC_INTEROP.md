# OpenAI, Anthropic & Antigravity Interoperability Guide

`scripts/workbench-mcp.mjs` exposes **38 MCP tools** (**16 model-callable + 22 app-only**) and **4 strict-CSP MCP Apps** (`ui://graft-robotics/workbench.html`, `demo-stage.html`, `motion-approval.html`, `cell-scaffolder.html`) using zero external dependencies.

All software gates, Envelope 0.3 `ZoneLease`, `SensorFabric`, and demo simulations carry **0 PL/SIL** safety credit and never replace hardwired **ISO 13850** emergency stops or dedicated ISO 13849-1 hardware safety controllers.

## Focused Demo Stage (`open_demo_stage`)

Use `open_demo_stage` (renders lightweight `ui://graft-robotics/demo-stage.html`, ~24 KB) or `open_workbench(tab="demo")` for a 60-second interactive multi-robot demonstration:

- **Natural-language incident ticket** -> live **Anthropic Claude** (`ANTHROPIC_API_KEY`), **OpenAI GPT** (`OPENAI_API_KEY`), **Ollama**, or **Offline Deterministic** planner -> deterministic **Envelope 0.3 `ZoneLease` + `ticket-1` `SensorFabric`** gate.
- **Judge fault controls:** `bad_spare` (RFE twist), `green_light_lie`, `partial_seat` (25 mm ToF protrusion), `wrong_sku`, `stale_telemetry`, `spindle_running`, `T4_CAM_FREEZE`, `Human in Aisle (HOLD)`, and **Hallucination Guard** (`DENY` on unsafe LLM swaps).
- **Dual-bridge UI:** Speaks standard **SEP-1865 MCP Apps** (`io.modelcontextprotocol/ui`, `ui/initialize`, `ui/notifications/initialized`, `ui/notifications/size-changed`) AND **`window.openai` Skybridge** (`openai/outputTemplate`, `window.openai.callTool`) inside a single strict-CSP HTML bundle.

## 1. OpenAI (Codex CLI, Responses API, Agents SDK & ChatGPT Apps)

### OpenAI Codex CLI (`stdio` or Streamable HTTP)

```bash
# Preview TOML merge (dry-run default)
node scripts/install-openai-codex.mjs

# Write to ~/.codex/config.toml (creates timestamped .bak backup)
node scripts/install-openai-codex.mjs --write

# Or register directly via Codex CLI
codex mcp add graft-robotics -- node "$(pwd)/scripts/workbench-mcp.mjs"
```

### Streamable HTTP MCP (`POST /mcp`, `GET /mcp` SSE, `GET /health`)

Required for **OpenAI Responses API (`type: "mcp"`)**, **ChatGPT Apps**, and **Anthropic Messages API (`mcp_servers`)**:

```bash
# Loopback-only default (127.0.0.1:8790)
node scripts/workbench-mcp.mjs --http --port 8790

# With Bearer token protection (mandatory if binding non-loopback)
export GRAFT_MCP_TOKEN="replace-with-strong-token"
node scripts/workbench-mcp.mjs --http --host 127.0.0.1 --port 8790 --bearer-token-env GRAFT_MCP_TOKEN
```

OpenAI Responses API example:

```json
{
  "model": "gpt-4.1",
  "tools": [
    {
      "type": "mcp",
      "server_label": "graft_robotics",
      "server_url": "http://127.0.0.1:8790/mcp",
      "require_approval": "never"
    }
  ],
  "input": "Call open_demo_stage with faultMode='bad_spare' and autoRun=true to investigate Server 6 cooling failure."
}
```

## 2. Anthropic (Claude Code, Claude Desktop & Messages API)

```bash
# Claude Code plugin
/plugin marketplace add craigm26/robot-gate
/plugin install graft-robotics@graft-robotics

# Or Claude Code stdio MCP directly
claude mcp add graft-robotics -- node "$(pwd)/scripts/workbench-mcp.mjs"

# Claude Desktop config merge (with .bak backup)
node scripts/install-claude-desktop.mjs --write
```

Anthropic Messages API Remote MCP example:

```json
{
  "model": "claude-sonnet-4-20250514",
  "max_tokens": 1024,
  "mcp_servers": [
    {
      "type": "url",
      "url": "http://127.0.0.1:8790/mcp",
      "name": "graft-robotics"
    }
  ],
  "messages": [
    {
      "role": "user",
      "content": "Open the DuckOps demo stage and test a green-light lie under ticket-1."
    }
  ]
}
```

## 3. Antigravity & MuJoCo Studio Bridge

In Antigravity, call `open_demo_stage` (or `open_workbench(tab="demo")`) and click **Sync MuJoCo Studio** to write `.robot-gate/sim_handoff.json` (`graft.sim_handoff/0.2`) for the live Pollen MicroDuck CAD MuJoCo Studio simulation (`DuckOps/sim/studio/`).
