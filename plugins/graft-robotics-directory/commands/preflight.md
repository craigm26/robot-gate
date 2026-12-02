---
description: Walk the person at the cell through robot-gate's pre-flight check before any motion, and explain the result.
---

Use the graft-robotics skill.

1. Ask which cell directory to use (default: the current one). If it has no `ROBOT.md` and `gate.yaml`, give the user `robot-gate init` from the skill and stop.
2. Run `robot-gate verify --dir <cell>` and report what it says.
3. Give the user `robot-gate check --dir <cell> --sim-only` to run. If they want the live bus probed, give them the `--live --port <port>` form and say it opens the arm's bus. Don't run either yourself.
4. When they have run it, run `robot-gate why --dir <cell>` and explain each failure in plain words, with the file that changed.
5. End by saying the check is software only: the hardwired E-stop and the cell's risk assessment still decide whether motion is allowed.
