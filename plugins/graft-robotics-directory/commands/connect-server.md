---
description: Explain how to add robot-gate's MCP server, which this plugin doesn't start.
---

This plugin ships skills and playbooks but no MCP server. robot-gate has its own server that runs on the user's machine, next to the cell, and the user adds it themselves.

Tell the user:

1. Install robot-gate as https://graftrobotics.ai/docs/#mcp-airgap says.
2. From the cell's directory, `robot-gate mcp-config --dir .` prints the configuration; or add it directly:
   ```
   claude mcp add robot-gate -- robot-gate mcp --dir .
   ```
3. Restart Claude Code in that directory and check `claude mcp list` shows `robot-gate` connected.

Don't run these commands for the user. Adding a server that works with a robot cell is their decision, made at their machine.
