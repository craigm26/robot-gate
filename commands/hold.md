---
description: Send a software HOLD to the gate at once, and read whether the gate confirmed it (0 PL/SIL; not an ISO 13850 E-stop).
argument-hint: "[optional reason for engaging software HOLD]"
---

# Immediate Software HOLD

Reason: `$ARGUMENTS`

1. **Send it now, no question first:** Call `software_hold` with `reason` set to `$ARGUMENTS` (or `"Operator requested immediate software HOLD via /graft-robotics:hold"` if empty).
2. **Read the gate's answer in `holdAction.state`, and pass it on in your first line:**
   - `on`: "HOLD is on. The gate refuses every move."
   - `incomplete`: HOLD is on, but a stop step failed. Tell the person `holdAction.do_now` first.
   - `failed`: no gate confirmed the HOLD, and the robot may still move. Tell the person `holdAction.do_now` at once (it names this cell's own stop, such as the red E-stop), then send the HOLD again. Never say that the HOLD is on.
   - `practice`: no gate was ever connected here, so no robot was stopped. Say so.
   - A group HOLD (`scopeUri`): name each cell in `holdAction.notReached`.
3. **Leave the release to a person:** Do not try to release the HOLD, turn motors on, or start a recovery move. A person at the robot checks the area and runs `robot-gate hold release --dir <cell>` there, or uses Release in the Cell Console with the clear token. No tool you have releases it, and you never ask for or handle the clear token.
4. **Say what it is not:** A software HOLD has **0 PL/SIL** and is **not** an emergency stop. It refuses the next move. For any danger the person uses the robot's own stop: the hardwired **ISO 13850** E-stop, or the stop means declared in `ROBOT.md`.
