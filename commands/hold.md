---
description: Immediately engage the software HOLD gate to block software-dispatched motion commands and record a signed audit entry (0 PL/SIL; not an ISO 13850 E-stop).
argument-hint: "[optional reason for engaging software HOLD]"
---

# Immediate Software HOLD

Reason: `$ARGUMENTS`

1. **Latch HOLD immediately:** Call `software_hold` right away with `reason` set to `$ARGUMENTS` (or `"Operator requested immediate software HOLD via /graft-robotics:hold"` if empty).
2. **Confirm audit latch (read-only):** Verify `softwareHold` is active and appended to `.robot-gate/audit_log.jsonl`. Do not clear HOLD, re-arm hardware, or dispatch recovery motion until the operator physically inspects the workspace and explicitly approves clearing it.
3. **Safety boundary:** State clearly that software HOLD provides **0 PL/SIL** functional-safety credit and is **NOT** an emergency stop; hit the hardwired **ISO 13850** E-stop immediately for any physical hazard.
