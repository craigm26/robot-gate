# graft-robotics (directory version)

Skills and playbooks for [robot-gate](https://graftrobotics.ai/docs/), for the Claude plugin directory.

This version ships one skill and three commands, and declares one remote MCP server: Graft's read-only connector at `https://graftrobotics.ai/mcp`. It needs no account and stores nothing you send it. Its five tools verify a cell passport against the signer's key, look a passport up in the public log, read the log head, find which domain publishes a signing key, and explain a robot-gate deny code. Nothing in this plugin runs on your machine: it has no local server, hooks or scripts, and it gives you every command that writes keys, signs records or reaches hardware instead of running it.

The full graft-robotics plugin, with robot-gate's local MCP server, the Workbench app and the hooks, is at the root of the robot-gate repository.

| Command | What it does |
|---|---|
| `/graft-robotics:preflight` | Verify the cell, have the user run the check, explain failures |
| `/graft-robotics:evidence-pack` | Build and verify an evidence pack |
| `/graft-robotics:record-change` | Record and sign a change to the cell |

robot-gate is a software check and audit trail. It claims no PL or SIL and does not replace hardwired E-stops, safety relays or a risk assessment.

License: Apache-2.0.
