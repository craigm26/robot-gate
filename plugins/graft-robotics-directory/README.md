# graft-robotics (directory version)

Skills and playbooks for [robot-gate](https://graftrobotics.ai/docs/), for the Claude plugin directory.

This version ships only markdown: one skill and four commands. It runs no MCP server, hooks or scripts, and it gives the user every command that writes keys, signs records or reaches hardware instead of running it. The full plugin, with the local MCP server, the Workbench app and the hooks, is at the root of this repository: `/plugin marketplace add craigm26/robot-gate`, then `/plugin install graft-robotics@graft-robotics`.

| Command | What it does |
|---|---|
| `/graft-robotics:preflight` | Verify the cell, have the user run the check, explain failures |
| `/graft-robotics:evidence-pack` | Build and verify an evidence pack |
| `/graft-robotics:record-change` | Record and sign a change to the cell |
| `/graft-robotics:connect-server` | How to add robot-gate's own MCP server |

robot-gate is a software check and audit trail. It claims no PL or SIL and does not replace hardwired E-stops, safety relays or a risk assessment.

License: Apache-2.0.
