# Changelog

## [Unreleased]

## [0.15.7] - 2026-12-29

- **A gate in its own account can serve glasses.** `serve --host <address> --network-token` keeps the token other
  devices send in a file only the gate's account can read, in place of `GRAFT_API_TOKEN` in the environment, which
  `robot-gate-cell` does not pass on. A new token is shown once, at a terminal. It never releases a HOLD. 0 PL/SIL.

## [0.15.6] - 2026-12-28

- **The gate can have its own Linux account (`systemd/gate-own-account.sh`).** Every real move already needs a
  person's signed approval, but a program in the account that runs the gate could read the signing key or open the
  servo port. `setup` moves the gate, the cell and the servo port to the account `robot-gate`; `check` tries the ways
  around it from your own account; `undo` puts everything back. Paired phones stay paired, and `phone pair`,
  `phone on`, `go-live`, `hold release` and `upgrade` work as `robot-gate-cell <command>`. 0 PL/SIL.
- **The Workbench works with a gate that has its own account.** A record it may not write no longer fails a tool;
  the gate keeps the cell's record itself.
- **A real MicroDuck does not move on a trust tier alone.** `/v1/microduck/execute` refuses it with
  `HITL_AUTHORIZATION_REQUIRED`: this release has no approval card for it. A stop always goes through. No released
  command had this route connected to a real one.

## [0.15.5] - 2026-12-28

### Security

- **The network token no longer releases a HOLD.** With `GRAFT_API_TOKEN` set, that token was the clear
  token too, so a program on the robot's computer that held it, an AI agent included, could release a
  HOLD. The clear token is now always a secret of its own. Whoever released a HOLD, paired a phone or
  enrolled an approver with `GRAFT_API_TOKEN` now needs the clear token.

### Fixed

- **A HOLD can be released while a gate with a network token runs.** `robot-gate hold release` and the
  console's Release button were refused (401), and the only way out was to stop the gate.
- **`serve --host <network address>` listens on 127.0.0.1 too.** HearAura's link, `phone pair`, `go-live`
  and `hold release` said the gate was not running, and a HOLD from HearAura did not arrive. If another
  program has that port on 127.0.0.1, the gate does not start and says so.

## [0.15.4] - 2026-12-27

### Fixed

- **A HOLD that is on but was not saved, or not fully recorded, no longer says to press the stop.** The
  gate asks only to look at its disk or log then. The pages added "Press the red E-stop now." above that.
  If the gate runs on the same power, that restarts it, and a HOLD that was not saved could be lost.

- **A watchdog that did not get the stop is named first.** When the disk failed in the same HOLD, the
  gate named only the disk, so nothing said to press the stop although the robot might still move.

- **The Copy button no longer asks for Ctrl+C on a phone.** When the browser does not let the page copy,
  it now says "Selected. Copy it."

## [0.15.3] - 2026-12-26

### Fixed

- **Pressing HOLD again no longer hides that an earlier HOLD got no answer.** When the gate answered
  reads but no HOLD, and a person pressed HOLD again within 3 seconds, a page went on showing the last
  status, also GREEN, until 3 seconds after the last press. It now shows HOLD FAILED as soon as one
  press gets no answer, with "Sending HOLD..." beside it, until a newer press is confirmed or a read
  that was asked after it shows a HOLD. This is on the console and on the workbench, approval and
  set-up pages.
- A read that was asked before a HOLD was confirmed no longer hides that HOLD while the next press is
  being sent.
- `scripts/glance.mjs`: a glance without its trust line or stop lines is worked out again from the
  same reply, so it can be drawn. No released gate sends one.

## [0.15.2] - 2026-12-26

### Fixed

- **A HOLD that got no answer is never covered by an older one.** When a page pressed HOLD, lost the
  network and had read an earlier HOLD less than 10 seconds before, it showed ON HOLD, and later GREEN,
  although the new HOLD had never reached the gate. It now shows HOLD FAILED until the gate answers
  that press, or until a read that was asked after it shows a HOLD. This is on the console and on the
  workbench, approval and set-up pages.

## [0.15.1] - 2026-12-26

### Changed

- **New SO-ARM101 cells get lower limits: 0.15 m/s and 15 N** (before: 0.35 m/s and 25 N).
  `robot-gate init`, `connect` and every other command that uses the preset now sign the same pair as
  the set-up card. These are limits the gate checks, not the speed of the arm. A move that asks for
  more is refused. Cells that are already signed keep their own limits.

## [0.15.0] - 2026-12-22

### Added

- **One status for every screen (`glance.py`).** `/v1/ready` now carries `glance`: one status
  (`green`, `amber` or `hold`), one plain reason and one next step. The console, `robot-gate status`,
  `go-live` and the phone show the same words. Green means that nothing needs you. It is software
  only (0 PL/SIL) and says nothing about the hardware around the robot.
- **`robot-gate hold`** sends a software HOLD at once, with no question. Exit code 0 means that the
  gate confirmed it. `robot-gate hold release` still needs a person at the robot.
- **`robot-gate serve --watch-origin ADDRESS`.** One named web page, such as the Graft Assist app for
  Even G2 glasses, may read `/v1/health`, `/v1/ready` and `/v1/activity` and stop the robot with
  `/v1/hold` or `/v1/estop`. Every other route refuses it with `WATCH_ORIGIN_REFUSED`, whatever token
  it sends. A stop is never refused because of this setting. No page is named by default. The page
  gets the replies a paired phone gets, with device paths and serial numbers hidden. Read the limits
  in `docs/GATE_HOST_HARDENING.md` first: the page holds the gate's full token, and a hostile page
  that has that token can get around this limit.
- `robot-gate` with no command prints the few commands to start with. `status` and `go-live` take
  `--details`.

### Changed

- **The cell console page is rebuilt** around the one status, with HOLD on every tab.
- `go-live` starts with the status, shows one list of steps and ends with one next step.
- Refusals and stop texts name the stop that the cell's `ROBOT.md` declares. They no longer name a red
  E-stop on a cell that has none.
- A phone that waits for its match code gets a short status that says nothing about HOLD or motors.

### Fixed

- **`robot-gate status` showed "HOLD clear" while a HOLD was on.** It now shows the HOLD, and says so
  when the gate did not tell it.
- **An approved `intent.plan` no longer counts as a clean run** toward the next trust level.
- The agent tool server reads HOLD and motor state from the gate, and runs no plan during a HOLD.
- `verify-audit` says whether a broken log is a line cut short (`audit repair`) or needs a person.

## [0.14.0] - 2026-12-18

### Added

- **Unified cell setup, one-screen status, and repeatable upgrades (`maintain.py`):**
  - `robot-gate status` prints one read-only screen (works offline, online, and in AI agent sessions) covering the running gate, auto-discovered systemd user unit (including custom names such as `bob-robot-gate-serve.service` with `%h` expansion), CLI/gate version mismatch, `ROBOT.md` signature, audit chain, loose secret permissions, declared `stop_means`, Change Check status, serial port, cameras, phone link, and the single next command.
  - `robot-gate setup` provides an idempotent 6-stage setup flow (signed `init`, comment-preserving `serial_port:` pin for a unique `/dev/serial/by-id` adapter, `stop_means` declaration, baseline Change Check `#1`, systemd user service install, and `go-live` handoff). `--check` and `--json` are read-only; mutating runs require a person at the robot terminal.
  - `robot-gate upgrade` replaces ad-hoc shell upgrade scripts: auto-detects the cell's systemd user unit, refuses while armed or in full auto, flags a latched software HOLD up front (and after restart) with `robot-gate hold release`, stops the unit, runs `uv tool install`, tightens `.robot-gate` permissions, restarts the unit (with rollback restart if install fails), waits for `/v1/health`, and refreshes an active phone link. Uses its own strict `check_upgrade_argv` allowlist without weakening `phone_cli.check_service_argv`.
- **Comment-preserving `serial_port:` writer (`gate_yaml_edit.py`):** `serial_port_value`, `set_serial_port_text`, and `write_serial_port` with atomic replace and parse-and-diff verification.
- **Cell Console UX (`ui.py`):** added a one-click Copy button (`#nextStepCopyBtn`) beside the Next step command and a compact metadata line (`#nextStepMeta`) for declared stop means, Change Check status, and `robot-gate status`.

### Fixed

- **Empty `principal_id` validation (`pairing.py`):** `_entry_from_enrollment_payload` now preserves an explicitly passed empty string `principal_id: ""` so `check_principal_id` rejects it instead of falling back to the JWK thumbprint when `robot_md` is absent.
- **Pairing tests without optional `ruamel.yaml` (`test_pairing_v2.py`):** skip the `ruamel.yaml`-only comment-preservation cases cleanly when `ruamel.yaml` is not installed while keeping the PyYAML fallback and signature checks active.

## [0.13.1] - 2026-12-17

### Security

- **Agents engage a HOLD; people release it.** The Workbench MCP server could release a HOLD:
  `app_clear_software_hold` took `humanConfirmed`/`estopVerified` booleans the caller set and
  the live bridge then read the gate's clear token by itself (`graft-clear.token`,
  `GRAFT_CLEAR_TOKEN`, `GRAFT_API_TOKEN`) and sent `POST /v1/release`. Any agent driving the
  Workbench could clear a HOLD. Now:
  - The live bridge has no release call and never reads the clear token (file or environment).
    It only reads, with no token, whether the gate holds (`GET /v1/ready`) and its newest
    release receipt (`GET /v1/audit/receipts`, `harness.estop_clear` ALLOW).
  - `app_clear_software_hold` never releases a HOLD. It refuses and says what the person does:
    at the robot run `robot-gate hold release --dir <cell>`, or use Release in the Cell
    Console with the clear token. The Workbench's own latch clears only when the gate serving
    the cell says no HOLD is on and has recorded a release newer than that latch. When the
    gate has no HOLD and no such release (it was down when the Workbench latched), the HOLD is
    put on the gate as well, so the person's release at the robot is what ends it.
  - A move, a pose move or arming no longer writes `softwareHold: false` to the Workbench
    state; only the follow step above clears it. Each Workbench latch records `heldAt`.
  - Engaging a HOLD (`software_hold`, `app_software_hold`, `robot_estop`,
    `swarm_segment_hold`) is unchanged: always allowed and immediate.
  - The person paths are unchanged: `robot-gate hold release` (terminal, refuses in an AI
    agent session, never prints the token) and the Cell Console (clear token typed).

## [0.13.0] - 2026-12-17

### Added

- **The robot's stop means.** `ROBOT.md` can declare `safety.stop_means.kind`:
  `hardwired_estop`, `power_switch`, `battery_or_unplug` or `none`, with `reason` (required,
  not empty and not TODO, for `none`), `decided_by` and `decided_at`. Under EU 2023/1230
  Annex III 1.2.4.3 an emergency stop is not required where it would not lessen the risk; the
  manufacturer or integrator decides that in the risk assessment, and the gate records the
  decision. A missing `stop_means` is `hardwired_estop`: every existing cell keeps exactly
  today's behaviour (`safety.estop.devices`, `robot-gate estop add`, the E-stop statement).
- `robot-gate stop-means set --dir <cell>` (`--kind`, `--reason`, `--by`): a person at the
  robot picks the kind, types the reason for `none` and their name, sees the sentence that
  will be recorded and types yes; `ROBOT.md` is written and re-signed with the same code as
  `estop add` (manifest lock, verified first read, same bytes before the write, sign in memory,
  atomic replace). Refused without a terminal, in an AI agent session, while armed and in full
  auto. It voids the live check and the stop statement. No HTTP route, MCP tool or agent path
  changes the stop means.
- `GET /v1/ready` and `GET /v1/status` add `stop_means` (`kind`, `reason`, `decided_by`,
  `decided_at`, `usable`, `problem`, `sentence`, `statement_version`, `statement_text`,
  `release_question`); `plain` adds `stop_means`.
- The checklist and go-live follow the kind. Hardwired: unchanged. `power_switch` and
  `battery_or_unplug`: "At the arm: switch off / unplug the robot's power while it holds still
  and check the servos go limp, then restore it." and a statement that this stop means was
  tested. `none`: no wiring or test step; the statement step becomes "On the phone: ..., then
  confirm the recorded decision: no stop device (reason: ...). Sign it." Step ids are the same
  for every kind, and the statement step is never dropped.
- A stop statement for any kind other than the hardwired E-stop: statement version
  `stop-means-1`, `tool_args` with `stop_means_kind` and `statement_sha256` (the SHA-256 of the
  exact words in `parameters.statement`), rebuilt from the signed `ROBOT.md` when the signature
  arrives. A statement for one kind or reason never counts for another. Arming and promotion
  still need a current statement for every kind.
- The signed statement record (`hitl.estop_attest`, the gate-decision record), the compliance
  bundle (manifest `stop_means`, the dossier, the ISO 13850 clause's `declared_stop_means` and
  first integrator check) and the digital instructions (EN, DE, FR) state the kind, and for
  `none` the reason and who decided: "No stop device. Owner's decision: <reason> (Craig,
  2026-12-17)." For a robot with no hardwired E-stop the digital instructions replace the
  E-stop steps with the declared stop means.

### Changed

- `robot-gate hold release` and the console's release ask about the declared stop means ("Is
  the power switch within your reach, ...?"; for `none`: "Are you at the robot, ...?") and send
  what was confirmed: `physical_estop_verified: true` for a hardwired E-stop only, else
  `stop_means_confirmed: "<kind>"`. The gate checks the body against the declared kind; for a
  robot with no hardwired E-stop it refuses `physical_estop_verified: true`, and it keeps the
  HOLD while the stop means cannot be used. Hardwired cells: unchanged.
- What the gate allows or refuses for moves is unchanged. A software HOLD is never a stop
  means. Software only (0 PL/SIL).

## [0.12.0] - 2026-12-17

### Added

- **One bring-up checklist.** `GET /v1/ready` adds `checklist` (the ordered steps, each with a
  stable `id`, a `status` of `done`, `now`, `later` or `blocked`, a `place` of `robot`,
  `terminal`, `phone` or `console`, a plain `instruction` that starts with the place, the same
  words without the place in `action`, and the exact `command` where a command does it), `now`
  (the id of the one step to do now) and `plain` (plain sentences for the HOLD, the live check
  and the step to do now). A new step says to wire the red E-stop so it cuts servo power and
  test it, before the E-stop statement; the gate cannot see wiring, so it counts as done once
  the statement is signed. A latched HOLD makes releasing it the step to do now. No existing
  field changed; the provisional phone view is unchanged.
- `GET /v1/status` adds `plain`: one sentence each for the live check (`latch_status`),
  Stage 2 (`stage2_status`), the watchdog, the HOLD and who caused the last one ("A phone that
  is not paired (192.168.68.60) pressed HOLD on Dec 13 at 7:01 pm.").
- `robot-gate go-live` (also `--check` and a run that stops early) prints the same list, the
  step to do now marked "→ NOW", and always ends with one line saying what to do next and
  where ("Now pick up the phone: ..."). `--json` adds `checklist` and `now`.
- `robot-gate hold release`: release a latched HOLD from the Pi, for a person at the robot. It
  refuses without a terminal and in an AI agent session, asks to confirm the red E-stop is
  within reach, finds the clear token the way `phone pair` does, never shows it, and sends the
  same `POST /v1/release` the console page sends.
- The Cell Console shows a "Next step" card at the top (the step to do now, large, its place,
  and the full list folded below) and, while a HOLD is on, the `robot-gate hold release`
  command.

### Changed

- go-live's HOLD sentence and next step name `robot-gate hold release`.

What the gate allows or refuses did not change.

## [0.11.0] - 2026-12-17

### Added

- **`hold_motion_on_open_changes` in gate.yaml (default off).** With `true`, `robot-gate serve`
  refuses every request that would move the hardware while `robot-gate change status` is not
  OK (an unrecorded change, a record waiting for a person, a blocked or rejected record, or no
  records). New deny code `CELL_CHANGE_HOLD`, with the reason from `change status`. It is
  checked when an approval is verified (moves, gripper, plans, sequences, arming, promotion,
  full auto), before an approval card is drawn, in the arming preconditions, before a MicroDuck
  command that is not a stop, and again in every dispatch right before the servo bus is written
  (approved moves, sequence steps and full-auto lease moves). A running sequence stops at its
  next step. HOLD, E-stop, `software_hold`, disarm, simulation moves, dry runs and status reads
  are never held.
- `GET /v1/status` and `GET /v1/ready` add a `change_hold` object (`enabled`, `held`, `ok`,
  `code`, `reason`, `next_step`, ...). `/v1/ready` sets `blocked_by: change_hold` when nothing
  else blocks; `next` keeps its meaning. No existing field changed.
- `robot-gate go-live --check` shows a change-records line when the setting is on, and does not
  say the robot is ready while the hold is on.

### Changed

- Wording only, no schema or field changes: the compliance pack, the console, the README and the
  plugin skills no longer show a readiness percentage or call a cell compliant or ready. They
  say plainly that change records are kept outside the safety-related control system (0 PL/SIL),
  are not the Annex III 1.2.1(f) tracing log, and list facts for the integrator's own Art. 3(16)
  decision.

## [0.10.0] - 2026-12-12

### Changed

- **One arm model for Bob (SO-ARM101 / SO-101): the official URDF.** The SO-101 URDF from
  TheRobotStudio/SO-ARM100 (Apache-2.0) ships as data in `robot_gate/data/so101/` with its
  licence. One forward kinematics and one numeric inverse kinematics (`arm_model.py`) replace
  the three copies 0.9.1 had: the move check (IK, the 5 mm `IK_UNREACHABLE` rule, the
  envelope and the swept path), the `physical_bench_pose` telemetry and the ROS 2 adapter's
  `analytical_fk_so_arm101` all use it. The 0.9.1 model put every joint zero at "arm straight
  out" with 60/125/125/120 mm links; the arm's real zero is "upper arm up, forearm level" with a
  117 mm shoulder, 116 and 135 mm links and a 159 mm tool, so 0.9.1 was 6 to 37 cm off.
- Gate joint degrees map to URDF angles by an explicit sign and offset per joint
  (`arm_model.BOB_URDF_JOINT_MAP`): pan +2.51 and lift +1.19 degrees from Bob's EEPROM
  calibration, the others 0. **The pan direction is not measured on Bob.**
  `arm_model.BOB_PAN_SIGN` is -1: + pan turns the arm to its left (+y), as in 0.9.1, so xyz
  moves are not mirrored against 0.9.1 (a point with y > 0 is still reached with positive pan).
  LeRobot's use of this URDF points the other way; calibration stage 2 measures it with one
  small move (`docs/ARM_MODEL.md`).
- **Named poses are checked at the point their joints reach (FK).** The typed `tcp_xyz_m`
  values are kept and reported in `/v1/bob/status` (`named_pose_check`) when they disagree
  with FK by more than 10 mm; `inspect_mat` and `retract` do (by 10 and 26 cm).
  `named_poses[*].tcp_xyz_m` in status is now the FK point (`typed_tcp_xyz_m` holds the typed
  number).
- The IK computes in the URDF frame and checks its limits in gate degrees, the frame of every
  joint command. No limit changed: joint limits, the IK safe ranges (wrist_flex +23.5 deg
  included), speed and torque caps, envelope bounds, keep-outs and the 5 mm rule are as in
  0.9.1.
- `/v1/ready` `camera` adds `frame_sizes`: the newest cached frame size per HTTP camera, read
  from the JPEG header (the OAK-D colour stream is 640x360).
- `phone on` and `phone pair` turn the camera on by themselves: when the gate names a camera
  source and `gate.yaml` does not already say `camera: false`, they write
  `phone_link: {camera: true}` to the cell's `gate.yaml`. `--camera` writes true, `--no-camera`
  writes false; `phone pair` takes both flags now. Never while the robot is armed or in full
  auto (then nothing changes and the output says so). The edit changes or adds one line, or
  appends two, and keeps every comment. `gate.yaml` is part of the live check, so the output
  says to run the live check again.

### Added

- **`kinematics.base_to_surface_m`** (optional) in the signed ROBOT.md, at the top level or in
  the embodiment: how far the arm's base (the bottom face of the URDF `base_link`) sits above
  the surface it works on. Absent: nothing changes. Present: no tool point may go below the
  surface (`BELOW_SURFACE`), and `/v1/bob/status` `surface` reports the named poses' heights
  above it and the rule for chess heights (`z_base = height - base_to_surface_m`). A value
  that is not a number in [0, 2] m refuses every move (`BASE_TO_SURFACE_INVALID`). There is
  no default.
- **Read-only servo survey:** `GET /v1/console/servo-survey` (loopback and the clear token).
  Per servo: present position, load, current (register 0x45), voltage, temperature, and the
  EEPROM minimum and maximum angle limits and offset. PING and READ packets only. Refused
  (`SERVO_SURVEY_BUSY`) while a `bob.sequence` runs, a move is in flight, full auto is on or
  the autonomy runner runs. Without a servo port it answers plain values marked `sim`.
  Recorded in the audit log (`servo.survey`).
- `cameras.jpeg_size` and `cameras.intrinsics_for_frame`: intrinsics from the camera's own
  numbers, scaled for the same shape at another size, never a 640x480 guess.

### Fixed

- **A move checks the point it moves to (`TARGET_MISMATCH`).** With `pose` or `xyz_m` sent
  together with `joints_deg`, 0.9.1 and the first 0.10.0 build checked one point and moved to
  another: `pose=retract` with `shoulder_lift 70, elbow_flex 53` was checked at retract's point
  while those joints put the tool below the base; `pose` with `xyz_m` moved the pose and
  checked `xyz_m`. Now the checked point is always the FK of the joints that would be sent.
  A pose or `xyz_m` that names a point more than 5 mm from it is refused with the new code
  `TARGET_MISMATCH` ("A step's pose or point is not where its joints would go"), on
  `/v1/bob/move`, the `bob.move` dry run and approval card, and the autonomy runner. A
  `bob.sequence` step already takes exactly one of `xyz_m` and `pose` and no joints. The MCP
  plan tools (`robot_dry_run_plan`, `robot_execute_plan`) move to `target_xyz_m` only and now
  refuse a step whose `pose` or `joints_deg` names another point.

- A `BELOW_SURFACE` refusal lowers an L3 robot to L1 exactly as an envelope refusal does
  (`trust.auto_demote` audit row, `auto_demoted` in the reply).

- `go-live` reads `/v1/ready` again after it turns the phone link on. That step may write
  `phone_link.camera` to `gate.yaml`, which voids the live check; go-live used to decide from
  the reading taken before it, skip the live check and say the steps were done. Now it says
  the live check no longer counts and runs it again.

- **The phone sees every camera the robot names.** The phone link took its camera list from a
  fixed `wrist` and `oakd`, so a camera named in `gate.yaml` (Bob's
  `cameras: {side: {url: http://127.0.0.1:8791}}`) got 400 through the link while the gate
  served it. The link now takes the names from `wrist`, `oakd` and `gate.yaml` `cameras`, read
  per request like the camera switch and with the gate's own name rule (stripped, lower case,
  `[a-z][a-z0-9_]{0,31}`); the request is still exactly `source=<name>`, nothing normalised.
  The camera on/off switch, the camera scope and the gate's 421 Host check are unchanged. A
  source the gate does not serve now answers 404 with the stable code `CAMERA_SOURCE_UNKNOWN`
  (it was a bare 404), and the link's own 400 `LINK_CAMERA_SOURCE_UNKNOWN` names no camera.
  `/v1/ready` `camera.sources` lists the configured names.

- **No device names reach a paired phone.** For a device bearer (a paired phone, through
  the phone link or straight): `X-Camera-Device` is a product label such as
  `Logitech Brio 101`, `OAK-D-Lite` or `USB camera`, never `/dev/video0` or a by-id name with
  the camera's serial number (the gate sets it, and the link maps whatever an older gate sends);
  `/v1/ready` sends `live_check.serial_port: null` with `serial_port_set`, an empty
  `serial_by_id` and no `serial_not_chosen_reason`; and every string in a JSON reply that names
  a device path, a by-id name, a serial port or a loopback URL with a port (the watchdog URL in
  `/v1/status` and `/v1/health`, servo telemetry ports) has that part replaced by
  `(hidden from phones)`; the words around it stay. The offline
  placeholder picture prints fixed words, never the error text with candidate device paths or
  a sidecar URL, for every caller. Callers on the robot without a device bearer get the full
  replies as before.

- **The same holds for every reply, not only reads.** The first 0.10.0 build scrubbed only
  GET replies, so a phone that ran the live check (`POST /v1/check`, the go-live path) got
  `metrics.mode` `bob_sts3215_readonly:/dev/serial/by-id/...` with the servo adapter's serial
  number, and, when the port could not be opened, the exception text that quotes it.
  `/v1/plan/execute` and the other move routes returned `HARDWARE_WRITE_ERROR` with the
  exception text and a hint naming `/dev/ttyACM0`. Now one scrub covers every JSON reply to a
  device bearer, GET or POST, at the gate, and the phone link applies the same scrub to every
  JSON reply it passes to a phone (so an older gate leaks nothing either). It also hides
  `[::1]:port`, `localhost:port`, `/home/` paths and short serial numbers such as `SN0001`
  (also dropped from camera labels), and leaves hashes, ids, versions and ordinary words alone.
  A signed document that had to change for a phone (the live check's receipt) is sent without
  its signature fields and with `redacted_for_phone: true`, since the signature would no
  longer verify; the receipt on disk and the reply to callers on the robot keep the signature.
  The scrub runs after the route has answered, so a stop is never delayed by it.

- **Freezing a skill needs a person's approval (`skill.freeze`).** `POST /v1/skills/freeze`
  wrote `skills/<name>.yaml` for anything holding the master token, and the L3 lease trusts
  a frozen skill file. Now a freeze needs a signed RCAN AUTHORIZE from a pinned approver, the
  same check a trust promotion uses: `POST /v1/skills/freeze/request {skill_name}` draws a
  `skill.freeze` card that names the skill and the SHA-256 of the exact file to be written (the
  digest an L3 lease names), then `POST /v1/skills/freeze {skill_name, authorization}` writes
  that file. The approval is bound to the skill's name, file digest, verified plan, tier and
  the ROBOT.md and envelope hashes, and is used once: an approval for one skill cannot freeze
  another, a new verified plan voids it, and a replay is refused (`HITL_AUTHORIZATION_REPLAYED`).
  Without an approval the answer is 403 with the stable code `SKILL_FREEZE_APPROVAL_REQUIRED`
  ("freezing a skill needs a person's signed approval"); an approval for another skill is 409
  `SKILL_FREEZE_MISMATCH`. The MCP tool `robot_freeze_skill` carries no approval, so it is
  refused with `SKILL_FREEZE_APPROVAL_REQUIRED` and writes nothing (its name, description and
  schema are unchanged). A device bearer may call the request with the propose scope and the
  freeze with the authorize scope; the phone link does not offer either route yet. Skill files
  already on disk load as before. The library call `intent.freeze_verified_skill` still writes
  without an approval; no gate route uses it.

- **A paired phone gets only JSON, a camera frame or the camera stream.** Round 2 scrubbed
  every JSON reply but sent any other reply as it was: on a network bind a paired phone's
  bearer could `GET /v1/compliance-pack` and receive the zip, whose signed `gate_receipt.json`
  names the servo adapter's by-id port and serial number, and `GET /` or `/console` (the HTML
  console) names `/dev/ttyACM0`. Now a device bearer gets only `application/json`,
  `image/jpeg`, `image/png` and the MJPEG camera stream (`multipart/x-mixed-replace`). The
  compliance pack and the console are refused before they run, and any other reply type (a
  zip, a page, text, bytes) after the route answered, both 403 with the stable code
  `DEVICE_REPLY_TYPE_REFUSED` ("this reply is for the robot's own screen, not for a paired
  phone. Open it on the robot itself."). An error inside a route reaches a device bearer as
  JSON 500 `GATE_ERROR`, not server text, and a reply header that names a device is dropped.
  The phone link applies the same allow-list to every reply it passes on, the camera frame
  included, so an older gate cannot send a phone anything else either. Callers on the robot
  (no device bearer) get the pack and the console as before.

- **The phone scrub knows more forms.** Also hidden now: any 127.0.0.0/8 address with a port,
  `::ffff:127.0.0.1` and the long IPv6 loopback forms (`[0:0:0:0:0:0:0:1]:8787`), a short
  serial in any case (`sn0001`), `S/N 123456` and `S/N:ABC123`, `serial: 5A7B0123` and
  `Serial Number: A1B2C3`, a bare by-id or by-path name without its folder
  (`usb-1a86_USB_Serial-if00-port0-5A7B012345`), URL-encoded device paths (`%2Fdev%2FttyACM0`),
  and dict keys as well as values (keys that hide to the same words are numbered). A string
  under a `serial`, `serial_number` or `sn` key is hidden whole. Signatures, base64 and plan
  bytes stay untouched, and ordinary words (`usb-c`, `serial port`, versions, times) are left
  alone. No gate reply was found to send any of these forms.

- A chat `move_xyz` with no usable target falls back to the FK point of the current `home`
  pose, not 0.9.1's typed home point (0.08, 0.0, 0.16), which the arm cannot reach.

### Notes

- **`home` and `ready` retuned.** With the real geometry their 0.9.1 joints put the tool at
  x 0.341 m and x 0.352 m, past the `so-arm101` preset keep-in (x up to 0.34 m), which refused
  the chess plan's last step (`pose=ready`), the autonomy runner's `ready` and a move with no
  target (`home`). New joints (pan, lift, elbow, wrist, roll): `home` (0, -40, 40, 12, 0) at
  (0.308, 0.012, 0.180) m, `ready` (0, -32, 45, 15, 0) at (0.303, 0.012, 0.115) m, both inside
  every joint limit and IK safe range; their `tcp_xyz_m` is now their FK point. The keep-in was
  not touched. Every named pose sits inside the preset keep-in with at least 15 mm to spare (a
  test holds this), and test cells use the preset as shipped. The new joints have not yet been
  run on Bob.
- Chess reach on the default board of the chess bridge (board level with the base, IK within
  5 mm, IK safe limits): hover 0/64 -> 16/64, grab 2/64 -> 24/64, place 0/64 -> 22/64. Only
  ranks 1 to 3 (far from Bob) are reachable; the near ranks need more elbow than +53 degrees
  or more wrist than +23.5. If Bob's base sits 0.15 m above the board, the same limits reach
  hover 50/64, grab 64/64, place 62/64 (the chess bridge must apply `base_to_surface_m`).
- The plugin's `world-model-sweep.mjs` still assumes 640x480 camera frames and its own arm
  model; the plugin is under directory review and was not changed.
- **Plugin follow-up (plugin files not changed here).** Plugin plans that carry joints plus a
  pose or a point now get `TARGET_MISMATCH` from the MCP plan tools: the plugin's geometry
  kernel (`scripts/geometry-kernel.mjs`: the arch moves, the wiggle scan, the learning sweep and
  the auto-home) sends `joints_deg` with a `target_m` that is its own FK under its old link
  model, which the gate's URDF FK no longer matches; partial joints get "cannot be checked".
  This fails closed. `scripts/live-bridge.mjs` still holds the old `home` and `ready` joints.
  Both belong in the plugin PR, with a `skill.freeze` card and the `SKILL_FREEZE_APPROVAL_REQUIRED`
  words for any plugin flow that froze skills through `robot_freeze_skill`.

## [0.9.1] - 2026-12-12

### Added

- **`bob.sequence`: one approval for a named chain of steps.** A goal of at most 80 characters
  and 1 to 24 named steps (a point or a named pose, an optional gripper percentage, an optional
  chess move). One AUTHORIZE at L2 runs the whole chain; at L1 the gate answers
  `SEQUENCE_NEEDS_L2`. The gate runs the chain on its own thread and checks every step again
  right before it is sent: trust tier, armed state, ROBOT.md, the E-stop statement, the
  envelope and the swept path. While a chain runs, other moves get `SEQUENCE_RUNNING`. A step
  goes out only after the servos read back within 5 degrees of the last one
  (`SEQUENCE_NOT_ARRIVED` otherwise), and a step that changes the gripper waits for the jaw.
- **`GET /v1/activity`:** what the arm is doing now, in plain words: `idle`,
  `waiting_approval`, `running` (step i of N, its name and the next one), `done`, `refused`
  or `stopped`. Paired phones read it through the phone link.
- **A HOLD during a chain opens the gripper first if a piece is held.** The HOLD latches first,
  then the gate sends one bounded gripper-open write (at most 0.5 s). The HOLD reply, including
  a phone's stop through the link, carries `gripper_released`: `true`, `false`,
  `"not_needed"`, or `"in_progress"` for a second HOLD while the first open is in flight.
  A fault in the middle of a chain (a tripped or silent watchdog, a live check that is no
  longer valid, the envelope, an unreachable point, a write error) is handled the same way.
  A person's own disarm or demotion stops the chain with no HOLD and no gripper open.
- **Camera frames for paired phones.** `GET /v1/camera/frame.jpg?source=wrist|oakd`, with the
  frame's age in `X-Camera-Frame-Age-Ms`; `/v1/ready` reports `camera.offered` and the sources.
  The camera is off unless the cell's `gate.yaml` says `phone_link: {camera: true}`. The gate
  and the link read that on every request, so turning it on or off takes effect at once, and an
  open stream from a phone ends when it is turned off. A phone needs the new `camera` scope.
  Frames are never stored. Camera routes answer only requests addressed to the robot itself
  (loopback names, the bind address or this machine's host name); any other Host gets 421
  `CAMERA_HOST_NOT_ALLOWED`.

### Changed

- **A move the arm cannot reach is refused.** When the inverse kinematics lands more than 5 mm
  from the requested point, the gate answers `IK_UNREACHABLE` instead of moving somewhere
  else. The envelope and swept-path checks use the forward kinematics of the joints that would
  actually be sent.
- `go-live`'s check run uses the cell's own pick tool name (such as `arm.reach`), not only
  `arm.move_bounded`.
- `phone on --camera` and `phone serve --camera` no longer turn the camera on by themselves;
  `gate.yaml` decides.

### Notes

- On an arm whose kinematic model is not calibrated, many points are now refused with
  `IK_UNREACHABLE` that 0.9.0 would have sent to a different place. That is the intended
  change. Calibrate the link lengths and joint zeros before relying on point moves.
- New holes are listed in `docs/GATE_HOST_HARDENING.md` under "Remaining holes".

## [0.9.0] - 2026-12-12

### Added

- **A phone link, built in.** `robot-gate phone on` starts robot-gate's own HTTPS listener for
  paired phones on this network (port 8795, the LAN address of the default route, never every
  interface), as a systemd user service with its own self-signed certificate under
  `<cell>/.robot-gate/phone/`. By default it does not use an address in the tailnet range
  (100.64.0.0/10) or on an interface whose name marks a VPN, tunnel or container (such as `wg`,
  `tun`, `tailscale` or `docker`). It cannot recognise every VPN by name, so check the address
  `phone on` prints. The gate itself keeps listening on loopback, so every local client works as
  before. The link answers an exact list of routes and nothing else, checks each request's body against what the phone app sends, sets the proposer id
  itself, and honours a device bearer exactly while the gate does. A stop from a phone needs no
  bearer and never waits: it takes no lock that a gate call can hold, and at the connection ceiling
  the oldest idle connection is evicted so a stop always gets in. A stop is reported as latched
  only when the gate said so. `robot-gate phone off | status | remove ID | serve` complete the
  group. `phone off` refuses while a gate the link can forward to says the robot is armed or in
  full auto, or does not say. It asks the gate the running link names (its `listen.json` and its
  unit), the one named in the folder you give, and a `--gate-port` you give other than the
  default; with nothing listening on any of those ports it turns the link off. A `phone on`
  that is refused because the port is taken leaves the link's unit as it was. `phone status`,
  `phone pair` and `go-live` say when the link runs but a stop from a phone cannot reach the gate
  (it forwards to another port, or no gate answers there), and never call that "on".

- **Pairing a phone is one command and six digits.** `robot-gate phone pair` (a person at the
  robot only) draws a short pairing QR in the terminal (41 columns by 21 rows), which the iPhone
  Camera or HearAura 1.8.1 scans. The phone then shows a six-digit match code; the person types it
  at the robot and the gate pins the phone's approver key in `safety.hitl_approvers`, re-signs
  ROBOT.md and puts the cell at L0, disarmed. The command finds the gate's clear token itself
  (nothing to type), refuses while the robot is armed or in full auto (it reads that again right
  before the enroll call, after the last question), says first when enrolling will drop the
  tier, and on every way of stopping (three wrong codes, Ctrl-C, a closed terminal, a signal, a
  gate restart) closes the pairing window and revokes the device it did not enroll. The QR holds a
  16-byte secret that is never sent over the network: the one-time code and the match key are
  derived from it, so the match code confirms the phone's key end to end, and the phone link, which
  sees the traffic, cannot make another key pass. Until the code is typed the phone's bearer is
  provisional: through the phone link and from other machines it can read only `GET /v1/ready`.
  Schema `robot-gate.pairing/0.2`: the link
  `hearaura://robot/pair/2/<HOST>:<PORT>/<SECRET>/<TLS>/<CELL>`, with test vectors in
  `tests/fixtures/pairing/`. See [docs/HITL_APPROVALS.md](../docs/HITL_APPROVALS.md).

- **`GET /v1/ready` and `robot-gate go-live`: one checklist before a real move.** The route says,
  from the gate's own facts, which step comes next: pair, enroll, declare the E-stop, record the
  rest pose, live check, E-stop statement, check run, arm. It holds no runtime lock, verifies no
  audit chain and reads no servo. It writes only when it finds a pairing enrollment that expired:
  it then revokes that device and records it. `robot-gate go-live` prints the same checklist,
  does what a command can do, then lists what is left on the phone: it turns the phone link on,
  asks for the E-stop's label and place (`robot-gate estop add`, which writes
  `safety.estop.devices` and re-signs), records the rest pose when you say the arm is in it,
  runs the live check through the gate, and records the one check run L0 needs with a dry run
  that draws no card. It never asks for the rest pose while the motors are on: when the live
  check or the rest pose stops counting while the robot is armed or in full auto, it says so and
  points to the phone (Drop to L0 and disarm, or HOLD). Without a terminal, or with `--check` or
  `--json`, it changes nothing, so an agent may run it to tell a person the next step. A paired,
  enrolled phone may ask the gate for a live check (`POST /v1/check`). The gate refuses a check
  from any caller while armed, in full auto, during a move or while another check runs
  (409 `CHECK_NOT_NOW`), and nothing can arm while a check runs.

- **A five-line install.** `uv tool install "robot-gate[robot]"` (a new extra: the server,
  approvals, the SO-ARM101 driver and ruamel.yaml, so enrollment and `estop add` keep the
  comments in ROBOT.md), `robot-gate init --dir ~/cell` (now signs by default; `--no-sign` to
  skip), `robot-gate install-systemd --user-unit --dir ~/cell --now` (a user unit with an
  absolute path, on 127.0.0.1 only; it asks before it replaces a unit that is not stopped),
  `robot-gate phone pair`, `robot-gate go-live`. The source package now carries this file.

- `robot-gate audit repair` moves a torn last line of the audit log aside and records that it did.

### Changed

- **A HOLD is stronger.** The latch is set before any lock or worker thread, and the rest of a
  HOLD waits at most 1 s for the caller's body. Nothing can arm, promote or start full auto while
  the latch is set, also when the HOLD lands in the middle of one; a release puts the mode to sim
  before it clears the latch. Every demote disarms, and a promotion without `arm` never leaves
  the cell armed. A HOLD that could not write its audit row or reach
  the watchdog still latches and says which step failed (`hold_complete`, `watchdog_notified`,
  `last_hold` in `/v1/status`). The latch is kept in `.robot-gate/hold.json`, so a HOLD survives a
  gate restart and is cleared only at the console. The Python MCP `robot_estop` tool now also
  latches the gate that serves the cell; before, it latched only its own copy.

- **The audit log costs the same at any size, and a damaged line does not stop the cell.** An
  append reads only the end of the file; chain checks run outside the lock a HOLD needs and are
  cached while the file is unchanged; a torn last line (a power cut) no longer stops appends or,
  after a restart, approvals, and is reported until repaired. Refusals from callers without
  credentials are counted into one row per kind and source instead of one row each.

- **Requests are refused before a signature is spent on them.** `POST /v1/trust/request-promotion`
  answers 412 with `SOFTWARE_HOLD_LATCHED`, `LIVE_CHECK_INVALID`, `EVIDENCE_INCOMPLETE`,
  `WATCHDOG_BLOCKED` or `APPROVALS_UNAVAILABLE`, or 409 with `CHECK_NOT_NOW` (arming while a check
  runs), when the gate can already see the approval would be refused; the approve-time checks are
  all still there, and their refusals now carry the same codes.

- **One servo port, chosen by the gate.** In order: `serial_port` in gate.yaml, the environment
  variable, the single servo adapter under `/dev/serial/by-id`, the old fallback. No route opens a
  device named by a caller (400 `PORT_NOT_CONFIGURED`), and a promotion reads servo health only
  after its approval is accepted, always, on that port. The servo read GET no longer rewrites the
  hardware baseline; `POST /v1/snapshot` does, and it needs every servo online.

- **The gate never signs a manifest it did not verify, and never leaves one half written.**
  Enrollment and `estop add` refuse when ROBOT.md's signature does not verify
  (`MANIFEST_SIGNATURE_INVALID`), sign the new text in memory, check the new signature and replace
  the file in one step, and write text values quoted. Enrollment then puts the cell at L0,
  disarmed; `estop add` refuses while the robot is armed or in full auto and changes no tier.
  `init` signs the file it writes, and `robot-gate sign` signs what is there: that is its job.
  These four take the manifest lock (`.robot-gate/manifest.lock`) around their read, sign and
  replace, and so do the commands that write a new cell (`packs install`, `onboard`, `handover`
  and the MCP `robot_scaffold_cell` tool), which also refuse while a gate serves the cell. A
  lock file that is a symbolic link is refused, never followed. The live check fails on a
  ROBOT.md whose signature does not verify, whatever gate.yaml says. Enrollment works with and
  without robot-md installed, and on manifests with and without front matter (with robot-md 2.6
  installed, 0.8.0 refused every manifest written by `robot-gate init`).

- **One serving gate per cell, among gates of 0.9.0 and later.** `serve` takes a lock on the cell
  before it starts; a second one is refused having changed nothing (`GATE_ALREADY_SERVING`).
  `install-systemd --now` tries that lock and does not start a gate on a port another gate holds.
  A gate older than 0.9.0 takes no such lock, so it must be stopped first (see Notes). A runtime
  that is not the serving one (the MCP server's, a command's) no longer rewrites the clear token
  file, revokes devices or ends a full auto lease. It still writes `.robot-gate/hold.json` on its
  own HOLD (the MCP `robot_estop` tool), so a gate that starts later comes up latched.

- **Network binds.** On a non-loopback bind every request from another machine needs a
  credential, reads included; only the stop routes, pairing completion and a short health reply
  are open. An empty `--host` is refused. Console-only routes (release, E-stop clear, pairing,
  enrollment) check the caller's own address per request. The docs pages are off.
  `/api/memory/export` writes only under the cell's export folder. Bodies with non-finite numbers
  or text that cannot be encoded are refused with 422, and never break a HOLD.

- Pairing codes are now 16 characters of base32. `GET /v1/pair/enrollments` and
  `GET /v1/pair/devices` carry `pairing_id`, `provisional`, `match_code_supported`,
  `attempts_left` and `already_pinned`. The 0.8.0 console pairing page and its fingerprint compare
  still work for older apps.

- No generated or shipped systemd unit runs a pre-start check any more (it replaced a live receipt
  with a simulated one at every start). Secret folders are created owner-only; `serve` warns about
  loose ones and the phone commands refuse or offer to close them.

### Notes

- The phone side of this release is HearAura 1.8.1. A phone paired with 0.8.0 keeps its bearer
  for reads and for HOLD. The gate treats it as an approver's phone again once it pairs with
  `robot-gate phone pair` (same key: six digits, ROBOT.md is not changed). `phone status` and
  `phone list` show such a phone as `0.8.0` and do not count it as paired, and `phone pair`
  goes on to the QR for it without asking. A `0.8.0` row that stays after the phone has paired
  again is a record no pairing can match: remove it with `robot-gate phone remove` and its id.
- A cell made by 0.8.0 needs no change by hand. A cell left in full auto by 0.8.0 has its
  lease ended and its tier set to L0 at the first start, as 0.8.0 did. Otherwise nothing is
  revoked or rewritten: it starts unlatched, and ROBOT.md and the trust file are left as they
  are. Two things read differently afterwards: a rest pose recorded while a servo was offline
  counts as not recorded (go-live says "The rest pose was recorded while a servo was offline.
  Record it again with every servo on."), and `robot-gate check` is refused while the serving
  gate has the motors on.
- Stop a gate older than 0.9.0 that still runs on the cell before you start 0.9.0 (for example
  its old systemd unit, before `install-systemd --user-unit --now`). It holds no serve lock, so
  the one-serving-gate check cannot see it when it listens on another port.
- What is left open is listed in [docs/GATE_HOST_HARDENING.md](../docs/GATE_HOST_HARDENING.md)
  under "Remaining holes". The main one: where agents run as the gate's own user, nothing but a
  separate gate user stops such a process from reading the clear token and enrolling a key of its
  own; the terminal check and the match code stop mistakes, not a hostile agent.
- Software only, 0 PL/SIL. Pairing, approvals, the E-stop statement and a phone's HOLD never
  replace the hardwired ISO 13850 E-stop.

## [0.8.0] - 2026-12-10

### Changed

- **A signed RCAN AUTHORIZE now decides every real move, arming and live trust promotion.**
  robot-gate checks it itself, inside `move_bob`, `command_gripper`, the intent plan executor
  (when armed), `arm` and `trust_promote`; chat commands and the autonomy runner reach the bus only
  through those. The AUTHORIZE (RCAN message type 45) must come from an approver pinned in the signed
  ROBOT.md `safety.hitl_approvers`, name the gate's own pending item through `invoke_thought_id`
  (plan hash, trust tier, ROBOT.md and envelope hashes, E-stop attestation id, all recomputed at the
  moment of use), be at most 30 s old for a move, and is single use. Spent approvals are written to
  the audit chain first and rebuilt from it on start. The servo bus write methods refuse unless an
  accepted approval is being dispatched. `confirm_hardware_estop`, `hardware_estop_verified` and the
  bench override booleans no longer grant live motion, arming or a live promotion; a promotion
  without an AUTHORIZE is accepted only as a `sim_only` rehearsal, which is a dry verdict that never
  changes the persisted tier and disarms armed motors. The bus guard also refuses a write while a
  HOLD is latched or the motors are not armed, checking and writing under the runtime lock, so a
  HOLD that lands during the servo preflight stops the write and uses up the approval.
  Simulation is unchanged, and `/v1/hold` and `/v1/estop` need no approval. Every refusal body
  carries `decision`, `allowed` and `code`. Needs `rcan>=3.11` (`rcan.hitl`). See
  [docs/HITL_APPROVALS.md](../docs/HITL_APPROVALS.md). 0 PL/SIL; never replaces the hardwired
  ISO 13850 E-stop.

- **Full auto (L3) unlocks from the phone with a fresh Face ID AUTHORIZE.** The existing
  `graft.autonomy_lease/0.1` is now issued only by `POST /v1/autonomy/full-auto/activate` with a
  signed AUTHORIZE (tool `autonomy.lease`, scope `admin`, at most 30 s old, single use) for a lease
  card the gate offers only once the Trust Ladder has earned it (L2 with 5 clean runs, frozen skills
  on disk, armed, current E-stop attestation, a signed ROBOT.md and an envelope, no hold). Inside the lease, live `bob.move` and gripper
  commands with a leased `skill_hash` run without a per-move signature only when the motion is one
  step of that frozen skill, and within every signed bound; anything else is refused. Only a paired
  phone's device bearer may request the lease, and the card shows the heartbeat key fingerprint. The phone is the dead-man: a signed `PENDANT_HEARTBEAT` (robot-md-pendant
  shape plus `lease_id` and `seq`, proposed to RRF) at least every 30 s, made with a per-lease session
  key bound into the unlock. A missed heartbeat ends it with HOLD_WATCHDOG and L0; any HOLD, fault,
  expiry or restart ends it, and so does the bound E-stop attestation lapsing
  (`L3_ESTOP_ATTESTATION_LAPSED`, at most 30 minutes after it was signed); re-entry needs a new
  AUTHORIZE. Heartbeats follow the closed P8 profile: `seq` starts at 1, unknown members and a
  non-string `fw_version` are refused. `GET /v1/autonomy/full-auto` gives
  the state for every surface. Glasses and the Watch can show it and HOLD, never unlock.

- **E-stop device ids are read from `safety.estop.devices[].id`** in the signed ROBOT.md (robot-md),
  so RCAN's `hardware_safety.physical_estop` stays a boolean. The `autonomy.lease` scope (admin) now
  comes from `rcan.hitl`; the gate no longer rewrites the PENDING_AUTH scope and refuses if an
  older rcan disagrees. Approver enrollment accepts only the RCAN `key_storage` values
  (`software`, `keychain-biometric-current-set`, `secure-enclave`, `tpm`, `hsm`, `hardware-token`,
  `x-...`) and is tested against robot-md's shared enrollment vectors
  (`tests/fixtures/robot_md/approver-enrollment-v0.1.json`).

- **Pairing, device bearers, TLS and stops (RG-4, RG-5).** `robot-gate serve --tls` makes a
  self-signed certificate on first run and prints its fingerprint on the console only. Console
  pairing (`/v1/pair/begin`, loopback plus the clear token) shows a QR with a one-time code; the phone
  completes it and gets its own scoped bearer (phone, glasses, watch and agent scopes; stored as
  SHA-256; revocable). Approver enrollment pins the phone's key in `safety.hitl_approvers` only after
  a person compares the fingerprint at the console, then re-signs ROBOT.md and drops to L0.
  `/v1/hold` and `/v1/estop` need no bearer, skip the CSRF check, accept any body, are rate-limited
  per source, and the first stop is always honoured. `serve` refuses to start while a key file is group- or world-readable. The live bridge and
  `execute_verified_motion` forward an `authorization` field unchanged. The safety hook also guards
  the cell signing key, approver key files, the TLS key, the bearer store and the clear token. See
  [docs/GATE_HOST_HARDENING.md](../docs/GATE_HOST_HARDENING.md) and
  `robot-gate/systemd/robot-gate-hardened.service` (a file to review; never installed by robot-gate).

- **Plugin 0.6.5: `safety-gate.mjs` no longer approves unflagged Claude Code tool calls.**
  When nothing is flagged, the PreToolUse hook now prints nothing under Claude Code instead of
  `permissionDecision: "allow"`. Before, that allow skipped the user's permission rules, the
  permission prompt and any PermissionRequest hook for every Bash, Write and Edit call. Every
  deny and ask is unchanged, and so is the explicit allow under an active L3 lease. Other hosts
  still get `{ "decision": "allow" }`.

- **`POST /v1/trust/record-run` is gate-internal.** External posts get 403
  (`TRUST_RECORD_RUN_GATE_INTERNAL`). The gate records clean runs from its own receipts: one
  allowed dry run at L0, and at L1 and above each live move or chain it dispatched under a signed
  approval. The console button now explains this instead of posting.
- **The signed E-stop attestation replaces the booleans in promotion and arm records.** Live
  promotion and arm records carry `estop_basis: signed_estop_attestation` and the
  `estop_attest_id`, and no longer claim `hardware_estop_verified` or `confirm_hardware_estop`.
- **One authoritative Trust Ladder.** `.robot-gate/trust_ladder.json` is robot-gate's own store
  (`schema: robot-gate.trust_ladder/1`, `authority: robot-gate`) with a top-level mirror of this
  cell's record for the Workbench and hooks. A demotion written to the file by another process is
  adopted; a raised tier is ignored and overwritten. The autonomy runner and the Workbench no longer
  treat a Workbench-written tier as authoritative once robot-gate owns the cell.
- Requires `bounded-embodiment>=0.2.0`.

### Added

- **Bounded Embodiment `gate-decision-0.1` records.** Every decision on a live move, arming, a trust
  promotion or an E-stop attestation, and every software hold, writes a `gate-decision-0.1` record
  (principal = approver `principal_id`, authority = AUTHORIZE `message_id`, `model_id` and
  `plan_hash` in `cmd`) to `.robot-gate/gate_decisions.jsonl`. A record with a null authority is
  never `allow`. Served at `GET /v1/audit/gate-decisions` and included, with its chain check, in the
  EV-03 export (`gate_decisions`).
- **PENDING_AUTH from `POST /v1/plan/dry-run`.** An allowed dry run (intent plan, `bob.move` or
  `gripper.command`) becomes the cell's one pending item: an RCAN PENDING_AUTH (type 10,
  `requires_auth_from_role: 3`) signed by the cell key, plus `canonical_plan_bytes`, the exact bytes
  `plan_hash` covers. A newer proposal replaces the older one. New routes: `GET /v1/pending`,
  `POST /v1/pending/reject`, `POST /v1/trust/request-promotion`, `POST /v1/hitl/estop-attest/request`
  and `POST /v1/hitl/estop-attest` (a signed human statement about the hardwired E-stop, not machine
  verification). `POST /v1/plan/execute` accepts `{plan_hash, authorization}`. After 3 DENYs in a row
  one proposer's proposals pause for 60 s.
- Test-wide guard (`tests/conftest.py`): no test can open a `/dev/tty*` or `/dev/serial*` device.

- **World-Model Sweep -> glTF scene for Blender (`scripts/world-model-blender.mjs`, schema `graft.world_model_blender/0.1`):**
  Writes `.robot-gate/world_model_sweep/scene.gltf` from the same resolvers as the MuJoCo bridge
  (keep-in, signed keep-outs, correlated entities, posed cameras, optional `.obj` live meshes), with
  per-object `extras` and fallback-filled entities named "(guessed)" in their own material. View only:
  writes no other file and changes no bound or plan. Passes the Khronos glTF validator with 0 issues.
  See [docs/BLENDER.md](../docs/BLENDER.md) (`0 PL/SIL`; hardwired ISO 13850 E-stop required).
- **World-Model Sweep -> MuJoCo MJCF & Sim-Perturbation Rehearsal Bridge (`scripts/world-model-sim.mjs`, schema `graft.world_model_sim_rehearsal/0.1`):**
  Converts exported `.robot-gate/world_model_sweep.json` + `transforms.json` bundles into
  contact-enabled MuJoCo MJCF scenes (`.robot-gate/world_model_sweep/scene.xml` with `implicitfast` /
  `elliptic` / `condim="3"` tabletop physics, visual-only `contype="0" conaffinity="0"` keep-in
  wireframe bounds and SE(3) OAK-D / Wrist FK / iPhone LiDAR camera mounts, and real collision-enabled
  `contype="1" conaffinity="1"` keep-out AABBs and correlated 3D entities including `build_hat_box`,
  hollow `open_box` rim walls, and dynamic `freejoint` `red_block` bodies), executes deterministic
  T0-T4 Envelope 0.2 pre-flight perturbation rehearsals (nominal ALLOW, +/- 5 mm / +/- 12 mm jitter,
  100% fail-closed DENY on T3 injected closed-box intrusion and T4 out-of-bounds breach) to
  `.robot-gate/world_model_sweep/sim_rehearsal_report.json` with optional honest local MuJoCo Python
  50-step settle verification (`passed` or `skipped_not_installed`), links a non-breaking
  `simRehearsal` pointer into `.robot-gate/sim_handoff.json`, and exposes a direct CLI
  (`node scripts/world-model-sim.mjs --workspace <dir>`) plus `app_export_sim_handoff` integration
  while preserving 15 model + 21 app-only = 36 MCP tools (`0 PL/SIL`; hardwired ISO 13850 E-stop required).
- **Posed Multi-Camera World-Model Sweep Exporter (`scripts/world-model-sweep.mjs`, schema `graft.world_model_sweep/0.1`):**
  Exports deterministic posed multi-camera bundles from OAK-D Lite stereo mast, eye-in-hand Wrist FK,
  and iPhone Pro LiDAR (`:8788`) captures and Learning Sweeps to `.robot-gate/world_model_sweep.json`
  and NeRF / 3DGS / COLMAP `.robot-gate/world_model_sweep/transforms.json`, with right-handed SE(3)
  camera-to-robot-base transforms, RICE-ready pairwise relative SE(3) transforms, honest `CAL` /
  `OAK-D LOC` / `EST` extrinsics provenance, correlated 3D entities, signed keep-in / keep-out AABBs,
  non-breaking `.robot-gate/sim_handoff.json` linkage, and target consumers (`3dgs`, `mujoco`,
  `robotec_ai`, `world_labs_atlas_3d`). Wired into `scripts/workbench-mcp.mjs` (preserving 15 model +
  21 app-only = 36 MCP tools) with read-only `worldModelSweep` metadata in CellState (`0 PL/SIL`;
  hardwired ISO 13850 E-stop required).

### Fixed

- **World-Model Sweep dropped entity sizes:** `dimensions_m`, `interiorMm` and `size_m` now travel
  with each correlated entity, so the MuJoCo scene uses a declared size instead of a fallback box.

## [0.7.3] - 2026-12-08

### Added

- **Tier 3 Bounded Autonomy (`L3_AUTONOMOUS` / `L3_FROZEN`), Out-of-Band 2FA Leases & 30s Dead-Man Heartbeat:**
  Mints short-lived `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) signed `.robot-gate/autonomy_lease.json`
  leases (60m default, 4h hard cap) unlocked via out-of-band 6-digit 2FA (local single-use salted
  terminal challenge or offline RFC 6238 TOTP authenticator, `0600` credentials hard-denied to LLM
  hooks). Enforces a 30-second dead-man heartbeat and fails closed to `L0_OBSERVE` on stale
  heartbeat, lease expiry, SW HOLD, `ROBOT.md` digest change, hand intrusion, iPhone stand drift
  `> 15 mm`, arm load guard (`>= 35%` load or `>= 8 deg` following error), or 3 grasp retries.
- **Phase 2 Local Watch Space Autonomy Runner (`GET`/`POST /v1/autonomy/runner` on `:8785`):**
  Adds `LocalAutonomyRunner` in Python `robot-gate` (`robot_gate/autonomy_runner.py`) with offline
  `pqc-hybrid-v1` lease and digest verification, default `dry_run=True` (0 torque), deterministic
  5-stage Watch Space execution (`status`, `start`, `step`, `stop`, `heartbeat`), and RFC 8785
  SHA-256 audit logging (0 PL/SIL credit; hardwired ISO 13850 E-stop required).
- **Workbench Plugin `0.6.4` (Remembered TOTP + Auth via QR, Native Helper Sensor QR, Cross-Camera Correlation, 3D Multi-Sensor Rig & 5-Stage Watch Space):**
  Adds zero-dependency inline SVG QR enrollment (`scripts/qr-svg.mjs`, strict default-deny CSP)
  inside the Workbench L3 AUTO Trust Popover with remembered-device protection (`forceRotate`
  2-click key rotation guard) and single-use 120s LAN **Auth via QR** (`:8789/auth` with
  `one-time-code` autofill), native **Pair QR** Helper Sensor popover (`graft.helper_sensor/0.1`,
  Browser Cam RGB vs. Graft Eye LiDAR toggle), calibrated physical bench kinematics
  (`computePhysicalBenchPose` / `solvePhysicalBenchDelta`), wide parallax **Learning Sweep**
  (`learning_sweep_plan` + automatic high-clear return to unobstructed `WATCHING_IDLE`),
  **Cross-Camera Reference-Point Correlation** (`correlateMultiCameraEntities`, per-camera mark
  overlay filtering, `entityId`/`cameraSource`, wrist eye-in-hand alignment & metric depth fusion),
  **3D Multi-Sensor Rig** (`resolveSensorRig3D` rendering OAK-D mast, live Wrist FK pod, honest
  iPhone `CAL`/`OAK-D LOC`/`EST` placement, live mm baselines, triangulation rays, and `Sensors`
  placement popover), continuous `WATCHING_IDLE` / `CONTAINER_OPEN_CHECK` / `BOX_CLOSED_STOP`
  standing-order Watch Space loop, high-arch obstacle-clearing transits (`buildHighArchBenchSteps`),
  STS3215 tactile grasp verification + load guards, and signed `.graftmem.json` memory ratcheting.
- **Post-Run Live Bench Proof Publisher (`scripts/publish-live-bench-proof.mjs`):**
  Offline-verifies `pqc-hybrid-v1` / Ed25519 `bench-record.json` signatures and SHA-256 hashes of
  all recorded media, enforces `0 PL/SIL` and `ISO 13850` boundary notices, refuses simulated or
  tampered runs, and outputs a ready-to-drop verified JSON + HTML snippet after an operator runs
  hardware live at the bench.

## [0.7.2] - 2026-12-08

### Added

- **HearAura CORS & Private Network Access (PNA) support (`robot-gate serve`):** Allows loopback
  HearAura / Apple / browser clients to connect to the local `robot-gate` bridge with strict
  preflight handling (`test_hearaura_cors_pna.py`), plus `/graft-robotics:assist` skill.
- **Workbench Plugin `0.6.2` (Integrator Platform v2 & Studio Visuals):** Ships 30 transparent
  studio WebP robot/prop visuals (`assets/robots/{stage,thumb}`), CNC tending keep-out template
  with 3-corner `trayGrid` mark generation, local integrator fleet catalog (Clients, Factories,
  Lines, Cells, Tray Recipes), RFC-4180 CSV/JSON bulk portability with private-key rejection,
  LiDAR 3-corner snap skew check, and No-CAD foundry batch queue.

### Fixed

- **Large stdio MCP JSON-RPC drain (`scripts/workbench-mcp.mjs`):** Wait for buffered stdout
  writes (>64 KB payloads such as `app_probe_hardware` with embedded thumbnails) to flush before
  exiting on stdin EOF.

## [0.7.1] - 2026-12-08

### Added

- **1-Command Offline Handover Wizard (`robot-gate handover` + `robot_handover` MCP tool):**
  Strictly read-only (`L0_OBSERVE`, `--sim-only`, 0% motor motion, 0 PL/SIL credit; never replaces a
  hardwired ISO 13850 emergency stop or ISO 12100 risk assessment). Auto-initializes an uninitialized
  cell with `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) keys, signed `ROBOT.md` and `envelope.json`,
  signed `foreseen_changes.yaml`, and a signed Change Check entry; runs the 4-stage + change_control
  gate fail-closed; builds the EU Machinery Regulation (EU) 2023/1230 compliance pack (`en`, `de`,
  `fr`) and signed `GRAFT_CELL_PASSPORT.json`; emits standalone zero-external-dependency
  `START_HERE_BUYER.html` + `VERIFY_OFFLINE.md` + `signer.pub.json` + `changes/` + sibling `.zip`
  with strictly 0 private keys; and self-verifies both folder and ZIP offline before returning.
- **Additional cobot presets in `robot-gate handover`:** Supports `kuka-iiwa14` and `fanuc-crx10`
  alongside `ur5e`, `fairino-fr5`, `xarm6`, `so-arm101`, `asimov-1`, and `microduck`.
- **MCP surface:** Exposes the 30th Python MCP tool (`robot_handover`) with generate and offline
  `verify_path` modes.

## [0.7.0] - 2026-12-07

### Added

- **4-Tier Latency Cascade & Signed Cell Swap Memory (`.graftmem.json`, `graft.cell_memory/0.1`):**
  Signed with `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) and verified offline across Python
  (`robot-gate memory verify --require-pq`), JS (`cell-memory.mjs`), and Rust (`graft-verify memory`).
  Strictly opt-in (`cell_memory`, `local_vlm`, `micro_head` default `enabled: false` in `gate.yaml`);
  memory entries and weight adapters provide 0 PL/SIL credit and can never widen `ROBOT.md` / Envelope 0.2
  bounds or override a deterministic `DENY`.
- **SHA-256 Pinned Adjustable Weights & Colab CLI Trainer:** `robot-gate model register | verify`
  for `<5 MB` int8/ONNX T1 Micro-Heads and T2 loopback local VLM / LoRA adapters (`ollama`, `vllm`,
  `llama_cpp`), plus `trainer/` dataset builder (with camera frame ingest), GGUF Q4 export, and
  benchmark/eval suite.
- **`graft-core >= 0.3.0` Rust hot-path parity:** Prebuilt multi-platform `abi3` wheels with
  `pqc-hybrid-v1` op 13 passport cross-checking and ISO 10218-2:2025 Annex M 29-region + SPOC PyO3 bindings.

## [0.6.0] - 2026-12-07

### Changed

- **Every signature robot-gate writes is now `pqc-hybrid-v1`: ML-DSA-65 (FIPS 204, pure mode,
  empty context) and Ed25519 over the same bytes; both must verify.** Existing slots keep their
  signing input; the alg becomes `pqc-hybrid-v1`, the value becomes
  `pqc-hybrid-v1.<ed25519 b64url>.<ml_dsa b64url>`, and `pq_kid` (first 8 hex of SHA-256 of the
  raw ML-DSA-65 public key) sits next to `kid`. Covers ROBOT.md footers, gate receipts, envelopes,
  passports (and signer-file `domain_proof`), change records and approver signatures, foreseen
  footers, hazard advisories, interop proposals and causal receipts, PLD evidence, bench records
  and the compliance pack. Envelope 0.2 documents carry the two halves as bounded-embodiment's own
  `Ed25519` + `ML-DSA-65` entries, because the 0.2 schema allows only `{alg, kid, sig}`.
- **ROBOT.md footer is robot-md's v=3, byte for byte.** `robot-gate sign` writes
  `<!-- ROBOT-MD-SIG v=3 kid=<kid> pq_kid=<8 hex> sig=pqc-hybrid-v1.<ed>.<ml> -->` over
  `robot-md/manifest-signature/v2\n` + the body (content up to the newline before the footer),
  the same footer and pre-image as `robot-md sign-manifest` and robot-md-gateway's verifier. v=3
  verifies as hybrid; v=2 (Ed25519 only, same pre-image) and the older unversioned robot-gate
  footer (Ed25519 over the bare body) verify as classical signature only, and are rejected from a
  key with an ML-DSA-65 half or under `--require-pq`. robot-md-gateway refuses the unversioned
  footer, so re-sign old cells.
- **Key files.** New keys are `.robot-gate/keys/robot_gate.key.json` / `robot_gate.pub.json`:
  `{"ed25519": {"pub", "sec"}, "ml_dsa": {"pub", "seed"}, "pq_kid"}` (robot-md's `ml_dsa.sec`
  is also read; signing with it needs `dilithium-py`). Legacy `.pem` keys still verify; signing with
  a PEM-only key stops with a pointer to `robot-gate keys upgrade`.
- **Verification policy (no downgrade).** Hybrid: both halves must verify. Ed25519-only records
  still verify and are reported as profile `ed25519`, "classical signature only". `--require-pq`
  (verify, change, bench, evidence, interop verify-chain, passport verify / verify-chain,
  compliance-pack) rejects them. An Ed25519-only signature from a key that has an ML-DSA-65 half
  is rejected.
- `cryptography>=50` (OpenSSL ML-DSA-65). Hashes stay SHA-256.

### Added

- `robot-gate keys new | upgrade | show`. `upgrade` keeps the Ed25519 half (same `kid`) and adds
  an ML-DSA-65 half.
- Cross-implementation vectors in `graft-verify/tests/data/pq/` (Python-signed and JS-signed),
  checked by the Python, Rust and JS test suites.

## [0.5.1] - 2026-12-01

### Added

- **Zero-config MCP stdio boot (`uvx robot-gate mcp --dir .` and `robot-gate-mcp`).**
  `robot-gate mcp` now falls back to a default `GateConfig()` when `gate.yaml` is absent instead
  of exiting with `FileNotFoundError`. Exposed `robot-gate-mcp` console entry point in
  `pyproject.toml`. Guarded `robot_get_status` and manifest-dependent MCP tools to return a clear
  `initialized: false` JSON response pointing to `robot_scaffold_cell`.
- **`robot_scaffold_cell` MCP tool (23 total tools).** Generates a cell Ed25519 keypair
  (`.robot-gate/keys/cell.key` mode `0600` + `cell.pub`, never returning private key material),
  writes and Ed25519-signs `ROBOT.md` v1.1 (starting at `L0_OBSERVE` with 0 PL/SIL hardwired
  ISO 13850 boundary notice), writes signed Envelope 0.2 `envelope.json`, `gate.yaml`,
  Ed25519-signed `foreseen_changes.yaml`, `hardware_safety_boundary.json`, `hardware_profile.json`,
  and optional loopback `gateway/bearers.yaml` + `gateway/start-gateway.sh` configured with
  `ROBOT_MD_MOTION_PRECHECK="robot-gate change status --dir .."`.
- **Guided MCP prompts (`prompts/list` and `prompts/get`).** Exposed 3 deterministic authoring
  prompts (`setup-robot-cell`, `author-robot-md`, `preflight-move-check`) directly over stdio JSON-RPC 2.0.
- **1-command Gemini CLI extension at repo root (`gemini-extension.json` + `GEMINI.md`).**
  Enables `gemini extensions install https://github.com/craigm26/robot-gate` backed by
  `uvx robot-gate mcp --dir .`.

### Changed

- Updated `build_connect_agent_bundle()` to emit `uvx robot-gate mcp --dir .`, the 1-command
  Gemini CLI extension install command, and `0.6.1` plugin metadata without hardcoded local paths.

## [0.5.0] - 2026-12-01

### Added

- **EU 2023/1230 compliance pack profile (`robot-gate compliance-pack --profile eu-2023-1230 --lang en|de|fr`).**
  Bundles Change Check M4 hash-chained change records, Annex IV/V technical documentation drafts,
  ISO 12100 risk CSV, `hardware_safety_boundary.json`, per-approver signing, CRA SBOM/OpenVEX,
  EU AI Act (Reg (EU) 2026/1744) governance card (`ai_system_card.json`), and Article 10(7) digital
  boundary instructions in EN, DE, and FR.
- **Change Check M4 & Fleet Vault sync.** Extended `robot-gate change` verification, Vault change
  sync (`vault_client.py`), and `wrist_roll` parity.
- **Cyber Resilience Act (CRA) tooling (`robot-gate cra sbom|hardening-check`).** Generates
  CycloneDX 1.6, SPDX 2.3, and OpenVEX v0.2.0 artifacts and runs deployment hardening checks.
- **Product Liability Directive (EU 2024/2853) Art. 9(4) evidence export (`robot-gate evidence-export --redact-secrets`).**
  Produces signed, GDPR-scrubbed evidence bundles with secret redaction.
- **ISO 10218-2:2025 Annex M 29-region pre-flight checks & SPOC authority (`robot-gate spoc status|claim|release`).**
  Deterministic 29-region biomechanical contact limit checks (`mechanics.py`) and Single Point of
  Control lease enforcement (`spoc.py`), with optional Rust `graft-core` acceleration and
  pure-Python fallback for `graft-core>=0.2.0` compatibility.
- **EU AI Act governance card, L0 shadow-trial reporter, and Art. 10(7) digital instructions.**
  Added `robot-gate eu-shadow-report`, `robot-gate digital-instructions`, and ROS 2 hook integration.
- **OSS MCP server EU parity.** Expanded canonical OSS MCP server to 22 tools covering EU compliance,
  change records, SPOC, CRA, and PLD workflows.

## [0.4.0] - 2026-11-30

### Added

- **Graft Bench (`robot-gate bench`).** A local web page that runs a robot, films
  it from every connected camera and signs one record of the run. Try it with no
  robot: `uvx robot-gate bench --open` runs a simulated arm whose six planned
  moves are each checked by the swept-path kernel before they run; two are
  denied on purpose and never run.
  - **Cameras:** any browser that opens the page records its own camera
    (laptop webcam on localhost; phones over self-signed HTTPS with `--lan`,
    joined by scanning the QR code the bench prints and shows).
    `--camera /dev/video0=Wrist camera@180` records a camera on the host with
    ffmpeg; the optional `@90/180/270` turns its picture upright.
  - **Real hardware:** `--check` and `--run` wrap your scripts (`{out}` is the
    run folder) and `--pause-service` stops a `systemd --user` unit for the
    run. When your script asks for a typed confirmation (`Type 'YES'`), the
    page shows the question and forwards exactly what the person types; the
    bench never answers for them. Stop sends Ctrl+C and is not an emergency
    stop.
  - **Script events:** scripts can call `robot_gate.bench.events.emit(...)`
    (`cell`, `telemetry`, `move`, `move_done`, `summary`). The page then shows
    the real cell, each move with its verdict as it is checked, servo telemetry
    and counters, and the events go into the signed record. The SO-ARM101 bench
    suite emits them.
  - **Signed record:** each run writes `bench-record.json` (Ed25519 over RFC
    8785 canonical JSON, SHA-256 of every file in the run folder).
    `robot-gate bench --verify DIR` re-checks it offline; `--trusted-key` pins
    the signer.
  - **Video:** `robot-gate bench --video DIR` turns a run into a wide
    (1920x1080) and a vertical (1080x1920) video with overlays timed from the
    signed record, the second camera as an inset, opening and closing cards
    (`--story none` to drop the story), and stills. Output goes to `DIR-media/`
    so the run folder still verifies. Needs ffmpeg.
- New dependency: `segno` (pure Python QR codes, BSD-3).

### Changed

- SO-ARM101 (Bob) wrist roll may go to -170 deg (was -90), with a per-joint
  encoder guard of 256 steps from the wrap for that joint only
  (`BOB_STEP_GUARD`); every other joint keeps 512..3584.

## [0.3.2] - 2026-11-30

### Changed

- **The Rust kernel (`graft-core`) also installs by default on Windows x86_64.**
  graft-core 0.2.0 now has a prebuilt Windows wheel. It was cross-built and
  checked (64-bit, exports the module entry point, links only Windows system
  libraries and `python3.dll`) but has not yet been run on Windows. If it fails
  to load, robot-gate uses the Python fallback, same verdicts; please report it.

## [0.3.1] - 2026-11-30

### Changed

- **The Rust kernel (`graft-core`) installs by default on Linux and macOS.** It
  was optional, so most installs ran the pure-Python path check, which is
  about 60 times slower (50 waypoints and 6 keep-out zones on a Raspberry Pi 5:
  44 us in Rust, 2.7 ms in Python, same verdict). graft-core 0.2.0 now ships
  prebuilt for Linux x86_64 and aarch64 (glibc 2.17 and later) and for macOS on
  Apple silicon and Intel. On other platforms, Windows included, robot-gate
  installs without it and uses the Python fallback, as before.

### Fixed

- `ci/cloudflare-build.sh` works with the bash 3.2 that macOS ships (it used
  `${1,,}`, which needs bash 4).
- The MuJoCo tests skip when the `sim` extra is not installed, instead of
  failing (MuJoCo 4 has no build for every platform, Intel macOS included).

## [0.3.0] - 2026-11-30

### Added

- **Change records** (`robot-gate change`, draft format 0.1). Every change to a cell gets one signed, hash-chained record that says what changed (limits, tool, hardware, task, checks, software, behaviour), whether each limit got stricter or looser, and whether the checks still pass. Records live in `.robot-gate/changes/` and are logged in the audit ledger. Commands: `change`, `change log`, `change verify`, `change status`, `change confirm`, `change reject`, with `--explain` and `--json`.
- **Foreseen changes** (`foreseen_changes.yaml`, draft 0.1). A signed file that declares which changes were planned for in the risk assessment and within what bounds (tighter limits only, listed tools, same-model hardware, tasks, software, behaviour). A change that matches is `inside`; one that does not is `review` and holds the cell until a named person confirms or rejects it. The file can be signed by a separate integrator key (`foreseen_public_key_path`). Commands: `robot-gate foreseen init|sign|show`.
- **Behaviour sources** (`behaviour.yaml`). Prompts, models and policies are recorded as behaviour changes. A foreseen rule of kind `behaviour` lets them change freely while the limits stay the same (`requires: [envelope_unchanged]`).
- `robot-gate change status --json` exits non-zero while a change is unrecorded, waiting for a person, or blocked, so a runtime can hold motion on it. robot-md-gateway 0.5.0a11 does this with `ROBOT_MD_MOTION_PRECHECK`.
- `robot-gate sign` re-signs ROBOT.md with the cell's existing key after an intended edit.

The records state facts. They never say whether a change is a substantial modification under EU 2023/1230; that decision stays with the manufacturer or integrator. The software has no safety rating.
