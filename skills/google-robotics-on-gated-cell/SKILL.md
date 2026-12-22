---
name: google-robotics-on-gated-cell
description: Use Google DeepMind's robotics plugin skills (so101-bringup, pick-and-place, workspace-calibration, rgb-object-localization, motion-planning) on an SO-101 cell where robot-gate owns the servo bus. Google's skills plan; every move goes to robot-gate as a proposal that a person approves on the phone. Don't use for simulation-only work or for an arm with no robot-gate cell.
---

# Google robotics skills on a robot-gate cell

A robot-gate cell is a folder with a signed `ROBOT.md` and `gate.yaml` (Bob's is `~/bob`), with the gate
answering at `http://127.0.0.1:8785/v1/health`. On such a cell robot-gate is the only process on the servo
bus. Google's skills still do the thinking; robot-gate does the moving.

## Division of work

| Use Google's skill for | Use robot-gate for |
|---|---|
| Camera discovery, workspace calibration, surface height, object localization | The arm's pose and joint limits: `gated_so101.py status` |
| Grasp strategy: hover height, top-down pitch, jaw alignment, retry logic | Every arm or gripper move: `gated_so101.py propose ...` |
| Motion planning around obstacles, choosing waypoints | Checking each waypoint against the signed limits, the person's approval, running it, the audit record |
| Bring-up and calibration of an arm with NO robot-gate cell | Anything that touches the bus on a gated cell |

## Rules

1. **Never open the arm's serial or CAN device on a gated cell.** Do not run Google's `wave.py`, its
   `calibrate.py` (except `--check`, when the gate is stopped and a person says so), `lerobot-calibrate`,
   LeRobot `SO101Follower.connect()`, the Feetech `scservo_sdk`, or any script that opens the arm's USB
   serial device. This is Google's own one-owner-per-bus rule; on this cell the owner is robot-gate.
2. **One move per proposal.** Plan the whole task, then send waypoints one at a time:
   `python3 ~/projects/robot-gate/examples/gemini-so101/gated_so101.py propose --xyz X Y Z [--gripper PCT] --wait 120`
   (metres in the base frame) or `--joints name=deg ...`, or `gripper PCT`. Gripper is 0 to 100 percent.
3. **A person approves each move on the phone.** You never hold or ask for the approval token, and you
   never run `robot-gate hold release`, `trust promote`, `arm`, or edit `ROBOT.md`, `envelope.json` or
   `gate.yaml` to get a move through.
4. **DENY ends that path.** Exit code 2 means the gate refused. Report the code and reason in plain words
   (for example `ENVELOPE_0_2_DENY`: outside the work box; `IK_UNREACHABLE`: the arm cannot reach it). You
   may re-plan to a different target that serves the task inside the limits. Do not nudge the same target in
   small steps to find a gap, and never suggest widening the limits to finish the task.
5. **A HOLD refuses every next move.** Exit code 4 means a HOLD is on. Stop asking for moves, say so, and wait for the person. Only a
   person releases a HOLD.
6. **L0_OBSERVE is preview only.** In L0 the gate answers ALLOW or DENY and nothing moves. Say that clearly
   instead of reporting a pick as done.
7. Software check only, no PL/SIL credit. In an emergency the person uses the stop means declared in
   `ROBOT.md` (a hardwired E-stop, where there is one) and stays in reach of it.

## Pick-and-place on a gated cell

1. `gated_so101.py status`: tier, HOLD, pose, joint limits.
2. Perceive with Google's skills (camera, `workspace-calibration`, `rgb-object-localization`); get the
   object and place target in metres in the arm base frame.
3. Propose in order, each with `--wait`: hover above object (gripper open), descend, `gripper` close,
   lift to hover, hover above place target, descend, `gripper` open, lift.
4. After each move, check with the camera (Google's `verify_grasp` idea) before proposing the next.
5. End with a short report: moves approved, moves refused with codes, anything held.
