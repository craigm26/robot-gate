---
trigger: always_on
description: "On a robot-gate cell, robot-gate is the only process on the servo bus; agents propose moves through it."
---

# robot-gate owns the bus

If `http://127.0.0.1:8785/v1/health` answers, or the workspace has a signed `ROBOT.md` with `gate.yaml`, a
robot-gate cell is active. On it, never open the arm's serial or CAN device from any script or skill
(including Google DeepMind robotics skills such as `so101-bringup/wave.py`, LeRobot `SO101Follower.connect()`
or the Feetech `scservo_sdk`). Propose each move with the `google-robotics-on-gated-cell` skill. A person
approves every move on the phone; DENY and HOLD are final for the agent.
