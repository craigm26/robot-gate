---
description: Build and verify a robot-gate evidence pack for an ISO 10218:2025 or EU 2023/1230 review.
---

Use the graft-robotics skill.

1. Confirm the cell's latest gate receipt passed (`robot-gate why --dir <cell>`). If it didn't, stop and explain the failures first.
2. Give the user `robot-gate compliance-pack --dir <cell> --out graft-compliance-pack.zip` to run. Mention the optional `--org`, `--integrator`, `--engineer` and `--rrn` fields.
3. When it exists, run `robot-gate compliance-pack --verify graft-compliance-pack.zip` and report the result.
4. Say what the pack is: evidence that the cell matched its declared and signed configuration when checked. It is not a certification and doesn't show the limits are adequate; the reviewer and the cell's risk assessment decide that. Details: https://graftrobotics.ai/docs/#ros2-compliance.
