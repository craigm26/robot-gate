---
description: Immediately engage the software HOLD gate to block software-dispatched motion commands and record a signed audit entry (0 PL/SIL; not an ISO 13850 E-stop).
argument-hint: "[optional reason for engaging software HOLD]"
---

# Immediate Software HOLD

Reason: `$ARGUMENTS`

1. **Latch HOLD immediately:** Call `software_hold` right away with `reason` set to `$ARGUMENTS` (or `"Operator requested immediate software HOLD via /graft-robotics:hold"` if empty).
2. **Confirm audit latch (read-only):** Verify `softwareHold` is active and appended to `.robot-gate/audit_log.jsonl`. Do not try to clear the HOLD, re-arm hardware, or dispatch recovery motion. Agents engage a HOLD; people release it: a person at the robot inspects the workspace and runs `robot-gate hold release --dir <cell>` there, or uses Release in the Cell Console with the clear token. No tool you have releases it, and you never ask for or handle the clear token.
3. **Safety boundary:** State clearly that software HOLD provides **0 PL/SIL** functional-safety credit and is **NOT** an emergency stop; hit the hardwired **ISO 13850** E-stop immediately for any physical hazard.
