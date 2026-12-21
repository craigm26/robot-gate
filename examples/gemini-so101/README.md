# Google's SO-101 wave, previewed through robot-gate

Google DeepMind's robotics plugin for Antigravity (`google-deepmind/robotics-antigravity-plugin`, Apache-2.0)
plans an SO-101 "Hello World" wave in `skills/so101-bringup/scripts/wave.py` and writes it straight to the
serial bus. On a cell where robot-gate owns the bus, that script cannot run. This example keeps Google's planner
and puts robot-gate's check in front of it instead.

`wave_through_gate.py` imports Google's `build_cute_wave_plan` unchanged, feeds it the arm's live pose and
joint limits from `GET /v1/bob/status` (the inputs wave.py reads on hardware), samples keyframes, and sends each
one to `POST /v1/plan/dry-run` as a `bob.move`. Nothing moves. Every answer is ALLOW or DENY with a reason and an
audit hash.

```
python3 -I examples/gemini-so101/wave_through_gate.py --plugin ~/.gemini/config/plugins/robotics --json out.json
```

## First result on Bob (2026-12-18, robot-gate 0.13.0, L0_OBSERVE, sim mode)

- 461 waypoints, 15.4 s at 30 Hz; 26 keyframes previewed: **6 ALLOW, 20 DENY**.
- The raised wave (hand 330 to 400 mm up) is refused: Bob's ROBOT.md workspace tops out at z = 250 mm.
  The worst keyframe is 146 mm outside the box.
- The start and end poses (Bob's own rest pose) are refused by about 8 mm: forward kinematics puts the rest pose at
  x = 348 mm against a declared x limit of 340 mm. Either the rest pose or the declared box needs a fix before a
  live run.

## Limits of this example

- Gripper: Google uses LeRobot's 0 to 100 percent, Bob's ROBOT.md bounds the gripper in degrees. The script sends
  `gripper_pct`, which the gate converts. Sending percent as degrees is refused (JOINT_LIMIT_EXCEEDED).
- Joint zeros: the planner's absolute pre-park pose (-48, 48, 20 deg) is read in Bob's joint convention, which may
  not match a LeRobot calibration. This is Google's planner on Bob's numbers, not a byte-exact replay of a LeRobot run.
- Each keyframe is checked from the arm's current pose, not from the previous keyframe, so the swept path between
  keyframes is not checked here. A live run would go through a gate-owned sequence and a person's approval on the
  phone, with the E-stop in reach.
- robot-gate is a software check with no PL/SIL credit. It never replaces a hardwired ISO 13850 emergency stop.
