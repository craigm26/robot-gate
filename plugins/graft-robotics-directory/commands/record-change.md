---
description: Record a change to a robot cell (new tool, moved fixture, edited limits) as a signed robot-gate change record.
---

Use the graft-robotics skill.

1. Ask what changed and why, in the user's words.
2. Give the user `robot-gate change status --dir <cell>` to inspect unrecorded changes since the last signed change record.
3. If the change edited `ROBOT.md` on purpose, have them run `robot-gate sign --dir <cell>` first.
4. Give the user `robot-gate change --dir <cell>` to run. It re-runs the checks and writes a signed change record if anything changed (do not suggest `--no-gate`). If the record needs human review (`review` verdict), give them `robot-gate change confirm <N> --dir <cell> --by "<their name or role>" --note "<why>"` (or `reject <N>`) to record their decision.
5. Check the output to confirm a new record was actually written (not `"Nothing recorded."`), then have them run `robot-gate change verify --dir <cell>` and `robot-gate change log --dir <cell>` to verify the change-record signatures and chain before reporting success. Details: https://graftrobotics.ai/docs/#change-records.
