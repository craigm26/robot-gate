# Bob's arm model (robot-gate 0.10.0)

robot-gate has one model of the SO-ARM101 (SO-101) arm: the official URDF
(`robot_gate/data/so101/so101_new_calib.urdf`, from TheRobotStudio/SO-ARM100, Apache-2.0,
licence next to it). `robot_gate/arm_model.py` reads it and gives:

- `fk_gate(joints_deg)` and `fk_gate_xyz_m`: the tool point (`gripper_frame_link`) in the base
  frame (`base_link`: x forward, y left, z up, origin at the bottom face of the base).
- `ik_gate(xyz_m, limits)`: a numeric inverse for the five arm joints. It tries the steepest
  tool pitch first and keeps the first answer whose joints are inside the limits. A point it
  cannot reach within 5 mm is refused by the gate as `IK_UNREACHABLE`.
- `bench_pose(joints_deg)`: the `physical_bench_pose` telemetry.

The move check (IK, envelope, swept path), the bench telemetry and the ROS 2 adapter's
`analytical_fk_so_arm101` all call it.

## Joint frames

Joint commands are in gate degrees: `(ticks - zero_ticks) * 360 / 4096`, zero ticks
pan 1970, lift 2230, elbow 2047, wrist 2048, roll 2188. The URDF angle is
`sign * (gate_deg + offset)` (`arm_model.BOB_URDF_JOINT_MAP`):

| joint | sign | offset (deg) | where it comes from |
|---|---|---|---|
| shoulder_pan | `BOB_PAN_SIGN` (-1) | +2.51 | Bob's LeRobot calibration midpoint (not measured as a move) |
| shoulder_lift | +1 | +1.19 | same |
| elbow_flex | +1 | 0 | same |
| wrist_flex | +1 | 0 | same |
| wrist_roll | +1 | 0 | same |

`BOB_PAN_SIGN = -1` means a positive gate pan turns the arm to its left (+y), the direction
0.9.1 used. **It is unmeasured.** The evidence is split: LeRobot feeds the same tick direction
into this URDF unchanged, where a positive pan turns right; the 0.9.1 bench docstring said a
positive pan turns left and called itself empirically calibrated on Bob, and it was right about
the lift and elbow zeros. The chess bridge and every past live run used 0.9.1's direction, so
the gate keeps it: an xyz move is not mirrored against 0.9.1. It is one named constant in
`arm_model.py`; the IK, the checks and the telemetry follow it.

Calibration stage 2 measures it with one small move: a few degrees of positive pan from a
centred pose, watched by a camera, before any xyz move off the centre line. If the arm turns to
its right, set `BOB_PAN_SIGN = +1`.

Limits stay in gate degrees: the joint limits and the IK safe ranges (wrist_flex at most
+23.5) are checked against the commanded numbers, never against URDF angles.

## Named poses

`home`, `ready`, `inspect_mat` and `retract` are checked at the point their joints reach.
`/v1/bob/status` lists both points per pose (`tcp_xyz_m` = FK, `typed_tcp_xyz_m` = the typed
number) and `named_pose_check` names the poses where they differ by more than 10 mm.

| pose | joints (pan, lift, elbow, wrist, roll) | FK point (m) |
|---|---|---|
| home | (0, -40, 40, 12, 0) | (0.308, 0.012, 0.180) |
| ready | (0, -32, 45, 15, 0) | (0.303, 0.012, 0.115) |
| inspect_mat | (0, -35, 52, 23, 0) | (0.274, 0.010, 0.078) |
| retract | (0, -45, 55, 10, 0) | (0.290, 0.011, 0.131) |

0.10.0 retuned `home` (was lift -25, elbow 30, wrist 0, at x 0.341 m) and `ready` (was lift
-10, elbow 40, wrist -20, at x 0.352 m): with the URDF both were past the `so-arm101` preset
keep-in (x up to 0.34 m), which refused the chess plan's last step (`pose=ready`), the autonomy
runner's `ready` and a move with no target (`home`). The keep-in did not change. Every named
pose now sits inside the preset keep-in with at least 15 mm to spare (a test holds this), and
`home` and `ready` are typed at their FK point. The new joints have not yet been run on Bob:
watch the first move to each.

## `kinematics.base_to_surface_m`

Optional, in the signed ROBOT.md, either at the top level or in the embodiment:

```yaml
kinematics:
  base_to_surface_m: 0.12   # base bottom face is 12 cm above the table
```

- Absent: nothing changes, and there is no default.
- Present (a number from 0 to 2 m): a move whose tool point is below the surface
  (`z < -base_to_surface_m`) is refused with `BELOW_SURFACE`; `/v1/bob/status` `surface`
  reports the value, each named pose's height above the surface, and the rule for chess
  heights (`z_base = height_above_board - base_to_surface_m`).
- Any other value: every move is refused with `BASE_TO_SURFACE_INVALID` until it is fixed.

Changing it means signing ROBOT.md again, which voids the live check like any other change.

## The servo survey

`GET /v1/console/servo-survey` (loopback, clear token) reads servos 1 to 6: position, load,
current (0x45), voltage, temperature, EEPROM min and max angle limits (0x09, 0x0B) and offset
(0x1F). PING and READ only. Use it to settle the joint offsets above before any calibration move.
