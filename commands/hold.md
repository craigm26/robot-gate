---
description: Immediately engage the software HOLD gate to block software-dispatched motion commands and record a signed audit entry (0 PL/SIL; not an ISO 13850 E-stop).
argument-hint: "[optional reason for engaging software HOLD]"
---

# Immediate Software HOLD

Latch the software HOLD gate immediately to block all subsequent software-dispatched motion commands.

Reason provided by operator: `$ARGUMENTS`

## Steps

1. **Engage software HOLD immediately**:
   - Call `software_hold` right away, passing `$ARGUMENTS` as `reason` (or `"Operator requested immediate software HOLD via /graft-robotics:hold"` if no reason was provided).
2. **Confirm latch & check status (read-only)**:
   - Confirm the HOLD latch is active and recorded in `.robot-gate/audit_log.jsonl`.
   - Do not attempt to clear HOLD, re-arm hardware, or dispatch any recovery motion until the operator has physically inspected the workspace and explicitly clears the condition.
3. **Critical safety reminder**:
   - State prominently in your reply that software HOLD provides **0 PL/SIL** functional-safety credit and is **NOT** an emergency stop. If there is any physical hazard, unintended movement, or collision risk, hit the hardwired **ISO 13850** Emergency Stop immediately.
