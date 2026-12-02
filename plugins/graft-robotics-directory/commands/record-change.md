---
description: Record a change to a robot cell (new tool, moved fixture, edited limits) as a signed robot-gate change record.
---

Use the graft-robotics skill.

1. Ask what changed and why, in the user's words.
2. Run `robot-gate why --dir <cell>` to show which files differ from the last record.
3. Give the user `robot-gate change --dir <cell> --by "<their name or role>" --note "<why>"` to run. It re-runs the checks and signs the record. Don't suggest `--no-gate`.
4. If the change edited ROBOT.md on purpose, they run `robot-gate sign --dir <cell>` first.
5. Afterwards, run `robot-gate verify-audit --dir <cell>` and report that the new record is in the chain. Details: https://graftrobotics.ai/docs/#change-records.
