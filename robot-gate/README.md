# `robot-gate`: Graft Robotics (`graftrobotics.ai`)

**Deterministic on-robot deployment harness, ROS 2 pre-flight boundary interceptor, Rust collision-check kernel, 6-family Hand HAL, evidence pack generator for ISO 10218:2025 & EU 2023/1230 reviews, and offline Graft Cell Console.**

Every time anything on a robot changes (`ROBOT.md` bounds, a skill/policy, an end-effector swap, or an arm moved onto a new desk or CNC cell), `robot-gate` runs a fast, offline 4-stage verification gate and emits a cryptographically signed `gate_receipt.json`. The on-robot runtime (`robot-gate serve`) and ROS 2 interceptor (`robot-gate ros2-bridge`) enforce a **hard receipt latch**: if a single byte changes or calibration drifts, the robot **refuses to arm or republish commands** until `robot-gate check` passes again.

> **Strict ISO 13850 Hardware E-Stop Boundary:** `robot-gate`, `graft-core`, `graft-watchdog`, and `robot-md-gateway` provide a deterministic, default-deny software enforcement gateway, pre-flight regression gate, and offline-verifiable RFC 8785 SHA-256 audit layer. They claim **zero PL/SIL risk-reduction credit**, are **NOT** a safety-rated emergency stop (ISO 13850), and **never** replace certified hardwired power cutoffs, ISO 13849-1 safety relays, light curtains, or physical spindle zero-speed interlocks.

---

## Graft Bench: run it, film it, sign it (`robot-gate bench`)

```bash
uvx robot-gate bench --open
```

A web page that runs a robot, films it from every camera you connect (laptop webcam, phones with `--lan`, or `--camera /dev/video0`), and signs one record of what happened. With no `--run` it is a demo: a simulated desk arm makes six planned moves, each checked by the swept-path kernel before it runs, and the two that break the cell's limits are denied and never run. Nothing talks to hardware.

![Graft Bench running the demo](https://raw.githubusercontent.com/craigm26/robot-gate/main/docs/graft-bench.png)

The run folder holds `bench-record.json`: every move and verdict, every camera recording and every file the run wrote, each with its SHA-256, signed with ML-DSA-65 (FIPS 204) and Ed25519 over RFC 8785 canonical JSON; both must verify. `robot-gate bench --verify <folder>` re-checks it offline; `--trusted-key` pins the signer. For real hardware, `--check` and `--run` wrap your scripts (`{out}` is the run folder), `--pause-service` stops a `systemd --user` unit for the run, and a typed confirmation your script asks for (`Type 'YES'`) is shown on the page and forwarded exactly as typed. Stop on the page sends Ctrl+C to your script; it is not an emergency stop.

---

## `<10s` Zero-ROS-Install Demo (`robot-gate demo --ros2`)

Run the scripted ROS 2 pre-flight and evidence pack demo in one command, **zero ROS 2 or robot hardware required**:

```bash
robot-gate demo --ros2
# Or structured JSON output for scripts / CI:
robot-gate demo --ros2 --json
```

In under 10 seconds, `robot-gate demo --ros2`:
1. Scaffolds a clean UR5e workspace and signs `ROBOT.md` v1.1 + `envelope.json` with ML-DSA-65 and Ed25519 (pqc-hybrid-v1).
2. Passes the 4-stage deterministic `robot-gate check --sim-only` gate and latches `gate_receipt.json`.
3. Feeds a 5-command ROS 2 mock stream (`L0_OBSERVE` shadow block, nominal `PoseStamped`, spindle keep-out violation, `NaN` coordinate injection, and overspeed `Twist`) through `ROS2BoundaryGate`.
4. Verifies the RFC 8785 / SHA-256 hash-chained `audit_log.jsonl`.
5. Generates and offline-verifies `graft-compliance-pack.zip` (evidence for an ISO 10218:2025 & EU 2023/1230 review, not a conformity assessment).

---

## Signatures: pqc-hybrid-v1 (ML-DSA-65 + Ed25519)

Every record robot-gate writes (ROBOT.md, envelope, gate receipt, change records, foreseen changes, passports, bench records, PLD evidence, hazard advisories, interop records) is signed with ML-DSA-65 (FIPS 204) and Ed25519 over the same bytes; both must verify. The value is `pqc-hybrid-v1.<ed25519>.<ml_dsa>` (base64url), with `pq_kid` next to `kid`. The `ROBOT.md` footer is robot-md's v=3 (`<!-- ROBOT-MD-SIG v=3 kid=... pq_kid=... sig=pqc-hybrid-v1... -->`, signed over `robot-md/manifest-signature/v2\n` + the body), the same bytes `robot-md sign-manifest` writes and robot-md-gateway verifies.

```bash
robot-gate keys new --out .robot-gate/keys/robot_gate.key.json   # mint a hybrid key (0600)
robot-gate keys upgrade --key .robot-gate/keys/robot_gate.key.pem   # add ML-DSA-65 to an Ed25519 key; kid is unchanged
robot-gate keys show .robot-gate/keys/robot_gate.pub.json
robot-gate verify --dir . --require-pq   # reject Ed25519-only (classical signature only) records
```

Older Ed25519-only records still verify and are reported as "classical signature only". If the signer's key has an ML-DSA-65 half, an Ed25519-only signature from it is rejected, so stripping the ML-DSA-65 half never turns a hybrid record into a valid older one. These signatures show a record is intact and who signed it; they carry 0 PL/SIL credit, like every other software check here.

## Architecture Highlights

- **ROS 2 Pre-Flight Boundary Interceptor (`robot-gate ros2-bridge`):** Drops cleanly between AI/VLA planners (MoveIt 2, OpenVLA, Isaac ROS, custom policies) and `ros2_control` / UR RTDE / Fairino FR5 / xArm6 without replacing ROS 2. Enforces signed `ROBOT.md` + Hard Receipt Latch + Trust Ladder speed clamping (`L0_OBSERVE` = 0% shadow deny, `L1` = 30%, `L2` = 60%, `L3` = 100%) and generates drop-in `graft_ros2_gate.launch.py` & `graft_ros2_params.yaml` bundles.
- **Evidence Pack for ISO 10218:2025 & EU 2023/1230 Reviews (`robot-gate compliance-pack`):** Produces a tamper-evident `graft-compliance-pack.zip` (`compliance_manifest.json` + Warm Workshop printable `compliance_dossier.html` + SHA-256 SBOM, strictly excluding all private keys) with fail-closed offline `--verify`. The pack is evidence for the integrator's review; the integrator decides conformity.
- **Opt-In Hosted Fleet Receipt Vault (`robot-gate vault push` / `status`):** Zero phone-home when `GRAFT_VAULT_API_KEY` is unset (works on air-gapped and ITAR/EAR cells). When opted in, pushes signed receipt hashes, verdicts, and drift telemetry to the Cloudflare D1 Fleet Vault (`POST /api/vault/receipts`) with 5-year active retention (+ a 10-year offline-verifiable archive export the integrator can keep with the EU 2023/1230 Annex IV technical file).
- **Rust `graft-core 0.3.0` + `graft-watchdog`:** Microsecond-scale PyO3 Rust spatial kernel (`box_signed_distance`, `check_swept_path_fast` at `1.96 µs/check`, and `316 Hz` / `3.16 ms p50` LAN 3D LiDAR point-cloud voxel-to-OBJ meshing with pure-Python fallback) paired with `bounded-embodiment` RFC 8785 JCS SHA-256 canonical hashing / Envelope 0.2 signing (ML-DSA-65 + Ed25519) and an independent OS-level `graft-watchdog` heartbeat supervisor (`0.22 ms p50` `/stop`).
- **6-Family Hand HAL (`mechanics.py`):** Deterministic grasp physics and interlock enforcement across `parallel_2f`, `concentric_3f`, `dexterous_5f`, `vacuum_suction`, `magnetic_atc`, and `bimanual_coordinated`.
- **Semantic-to-Deterministic Ratchet (`semantic_guard.py`):** Monotonic 4-tier trust ladder (`L0_OBSERVE` → `L1_ATOMIC_ASSIST` → `L2_SUPERVISED_CHAIN` → `L3_AUTONOMOUS_FROZEN`) freezing skills that passed every check into zero-LLM-jitter `skills/<name>.yaml`.
- **Graft Cell Console (`robot-gate serve --dir ... --port 8785`):** Local-first, zero-cloud FastAPI harness + operator UI with hard receipt latch, live actuator telemetry, trust-ladder controls, software hold/release, and EV-03 offline JSON audit export.
- **Guided Onboarding (`6 personas`), Portable SET Kit & Shop CapEx Planner:** `robot-gate onboard` (`cnc`, `lab`, `oem`, `benchtop`, `ehs`, `ros2`), `robot-gate set` RoboCurve Six Easy Tasks rehearsal, and `robot-gate plan` 20-asset Shop Swarm ROI optimizer.

---

## Quick start: set up, check, maintain

```bash
uv tool install "robot-gate[robot]"
robot-gate setup --dir ~/cell     # guided 6-stage setup: signed ROBOT.md, serial pin, stop means, baseline, service
robot-gate phone pair             # scan the QR, type the 6 digits the phone shows
robot-gate go-live                # checklist; does what it can, says what is left
```

Day-to-day maintenance:

```bash
robot-gate status --dir ~/cell    # one-screen read-only status (gate, service, signature, changes, phone, next step)
robot-gate change --dir ~/cell    # record what changed after an edit or part swap
robot-gate upgrade --dir ~/cell   # repeatable in-place upgrade (detects service, refuses while armed, checks health)
```

- `robot-gate setup` is idempotent: it checks what is already done and runs only the missing steps (signed `init`, pinning a unique `/dev/serial/by-id` adapter in `gate.yaml`, declaring the stop means in `ROBOT.md`, recording baseline Change Check record `#1`, and installing the systemd user service). Pass `--check` or `--json` for a read-only preview (works in AI agent sessions).
- `robot-gate status` gives one read-only screen covering the running gate, systemd unit, `ROBOT.md` signature, audit chain, secret permissions, stop means, Change Check state, serial port, cameras, phone link, and the single next command.
- `robot-gate upgrade` replaces ad-hoc shell upgrade scripts: it auto-detects the cell's systemd user unit (including custom names such as `bob-robot-gate-serve.service`), refuses while the robot is armed, flags a latched HOLD up front with `robot-gate hold release`, stops the unit, runs `uv tool install`, tightens `.robot-gate` permissions, restarts the unit, waits for `/v1/health`, and verifies the phone link. Pass `--check` for a dry run.
- `robot-gate init` makes a cell: `ROBOT.md` signed with a new key (ML-DSA-65 + Ed25519), `gate.yaml` and a placeholder baseline. The cell starts in L0 with motors locked. `--no-sign` makes an unsigned cell for trying things out; it cannot pair a phone.
- `robot-gate install-systemd --user-unit --dir ~/cell --now` writes `~/.config/systemd/user/robot-gate.service` (the absolute path of the `robot-gate` you ran it with, no `User=`, no pre-start check), reloads your user manager, then enables and starts it. The gate listens on `127.0.0.1:8785` only: any other `--host` is refused, because go-live and the phone link reach the gate on 127.0.0.1. It does not start a second gate when a gate of 0.9.0 or later already serves the cell (it tries that gate's `serve.lock`) or when the port is taken. A gate older than 0.9.0 takes no serve lock: stop it first. When the new unit differs and the old one is not stopped (running, starting, restarting, stopping or failed), it asks before it replaces the file; without a terminal it refuses. It never restarts a running gate. If linger is off it says so: the gate then stops when you log out. Without `--now` it writes the unit and prints the line that starts it. `--user NAME` still prints a system unit for `/etc/systemd/system`. A cell path with a backslash or a control character is refused: a unit file cannot carry it safely.

### Pairing a phone (`robot-gate phone pair`)

A step for a person at the robot. It refuses without a terminal and when an AI agent session marker is set. Agents must not pair a phone, see the pairing QR or the match code, or handle the clear token. Where agents run as the gate's own user nothing enforces this: such a process can read the clear token and enroll a key of its own. The terminal check, the plugin hook and the match code stop mistakes, not a hostile agent. Only a separate gate user stops that ([docs/GATE_HOST_HARDENING.md](../docs/GATE_HOST_HARDENING.md)). It turns the phone link on if it is off and says so. It draws a pairing QR: it works once, for 2 minutes. Scan it with the iPhone Camera, tap "Open in HearAura", tap "Pair with this robot" and confirm with Face ID. The phone then shows a 6-digit match code. Type it at the robot. When it matches, the gate pins that phone's key in `ROBOT.md` as an approver and re-signs it, which drops the cell to L0 and disarms it: the live check and the E-stop statement must then be done again. So it refuses while the robot is armed or in full auto, and above L0 it says this first and asks before it enrolls. It reads the robot's state again right before the enroll call, after the last question, and sends nothing when the robot is armed, in full auto, or the gate does not say. A phone whose key is already pinned changes nothing and is not asked. It draws no QR when the phone link runs but a stop from a phone cannot reach the gate (the link forwards to another port, or no gate answers there). After a good enrollment it checks the link once and says so when phones cannot reach the robot. If it does not match three times, nothing is enrolled and the device is removed again. It finds the gate's clear token itself: it tries every token file the gate may have written, newest first, and keeps the one the gate accepts. When none works it says so and asks nothing: the gate writes its token only when it starts, so restarting the gate (`systemctl --user restart robot-gate`) fixes it. It asks you to type the token only with `--ask-token`. `phone remove` finds the token the same way. Pairing lets the device in and approves nothing: every real move still needs the signed card on the phone (hold, Face ID, one signed approval the gate checks).

### Go live (`robot-gate go-live`)

The checklist before a real move, the same one the phone shows (`GET /v1/ready`). With a terminal it does what a command can do, in order, then lists what is left on the phone:

1. It turns the phone link on if it is off. With no phone paired or no approver pinned it says "Run: robot-gate phone pair".
2. With no red E-stop declared in `ROBOT.md` it asks its name and where it is, as `robot-gate estop add` does. A robot whose `ROBOT.md` declares another stop means (`safety.stop_means`, below) skips this; one whose stop means cannot be used stops with "Next: robot-gate stop-means set".
3. It prints the serial port the gate reads the arm on. If that path does not exist, or there are several serial devices and the gate fell back to its default, or the gate says why it did not choose the only one, it prints the exact `serial_port:` line for `gate.yaml` and stops: the gate must be restarted to read it. go-live never sends a port and never restarts the gate.
4. It asks you to put the arm in its rest pose and records the baseline (`POST /v1/snapshot {"live": true}`), when none is recorded.
5. It asks you to put the arm in its rest pose with servo power on and runs the live check (`POST /v1/check {"live": true}`): the gate reads its own hardware and signs a receipt, good for 60 minutes. It shows "Live check passed. Good until HH:MM." or the failure and the one most useful next step.
6. At L0 only, with no card waiting and no HOLD latched, it records the one check run L0 needs: a dry run of one slow point well inside the envelope that moves nothing and draws no card on the phone.
7. It checks the phone link again. When the link is off it says that phones cannot reach the robot, including their HOLD button, ends with `Next: robot-gate phone on` and exits 1. It never turns the link on again by itself in the middle of a run.
8. It ends with what is left on the phone (the stop statement, turning on the motors) and the HOLD sentence.

Every run, also `--check` and a run that stops early, then prints the one bring-up list: the same steps `GET /v1/ready` serves as `checklist` and the Cell Console shows in its "Next step" card. Each step starts with where it happens (at the arm, on the Pi, on the phone, on the console page), and the step to do now is marked `→ NOW`. The last line always says what to do next and where, for example:

```text
→ NOW     5. On the Pi: run the live check with the arm at rest and servo power on. Run: robot-gate go-live --dir /home/me/bob
  later   6. At the arm: wire the red E-stop so it cuts servo power, then test it.
  later   7. On the phone: HearAura, Robot tab, Go live, then test the red E-stop and sign the E-stop statement. Sign it only for an E-stop that is wired and tested.
...
Now, on the Pi: run the live check with the arm at rest and servo power on. Run: robot-gate go-live --dir /home/me/bob
```

When a HOLD is latched, releasing it comes first: `robot-gate hold release`. The gate cannot see wiring, so the wiring step counts as done once the E-stop statement is signed.

The E-stop steps follow the stop means `ROBOT.md` declares (see "The robot's stop means" below). For `power_switch` and `battery_or_unplug` the wiring step reads "At the arm: switch off / unplug the robot's power while it holds still and check the servos go limp, then restore it." and the phone statement says that stop means was tested. For `none` there is no wiring or test step, and the statement step reads "On the phone: ..., then confirm the recorded decision: no stop device (reason: ...). Sign it." The statement step is never dropped: with `none` a person still signs it. For a `none` cell after the live check:

```text
  done    3. On the Pi: declare the stop means. Run: robot-gate stop-means set --dir /home/me/bob
  done    4. At the arm: put the arm in its rest pose with servo power on, then on the Pi run: robot-gate go-live --dir /home/me/bob
  done    5. On the Pi: run the live check with the arm at rest and servo power on. Run: robot-gate go-live --dir /home/me/bob
→ NOW     6. On the phone: HearAura, Robot tab, Go live, then confirm the recorded decision: no stop device (reason: Small desk arm; the servos stall under 1 N at the gripper). Sign it.
  later   7. On the Pi: record one check run (nothing moves). Run: robot-gate go-live --dir /home/me/bob
```

While the robot is armed or in full auto it never asks you to put the arm in its rest pose. When the live check or the rest pose no longer counts with the motors on, it says why and stops: "On the phone: Drop to L0 and disarm, or press HOLD. Then run robot-gate go-live." It never sends a demote or a HOLD itself.

At L3 with the motors locked the gate offers no way to turn them on, so go-live says to lower the level first: on the phone, Drop to L0 and disarm, or on the gate's console page, Demote -1 (to L2). When the gate cannot accept an approval (approvals not installed, the cell's signing key not usable, or its spent approvals not rebuilt from the audit log), go-live says which and what to do, and stops.

It never arms, never promotes, never records the E-stop statement (or the stop statement) and never clears a HOLD: those are signed acts on the phone, or done at the robot (`robot-gate hold release`, or the gate's console page). When ROBOT.md does not verify, at the start or after any question, it stops with "ROBOT.md does not verify. Someone changed it after it was signed. Check it, then sign it yourself: robot-gate sign --dir <dir>". It never reads or sends the clear token. When the gate needs `GRAFT_API_TOKEN` it sends the one in its environment. Without a terminal, inside an AI agent session, or with `--check` or `--json`, it only reads (GET requests, no file written), so an agent can tell a person the next step. Exit 0 ready (or, when acting, nothing left at the robot), 1 not ready, 2 setup problem.

### Releasing a HOLD (`robot-gate hold release`)

A step for a person at the robot. It refuses without a terminal and when an AI agent session marker is set, like `go-live` and `phone pair`. It reads `GET /v1/ready` first and changes nothing when no HOLD is on. It says who caused the HOLD in plain words ("A phone that did not give its name (192.168.68.60) pressed HOLD on Dec 13 at 7:01 pm."), asks your name for the audit log (or `--by NAME`) and asks you to confirm the stop means `ROBOT.md` declares: "Is the red E-stop within your reach, and is the arm clear of people and things?" for a hardwired E-stop (and for a cell that declares no stop means), "Is the power switch within your reach, ...?" for `power_switch`, "Is the plug or battery within your reach, ...?" for `battery_or_unplug`, and "Are you at the robot, and is the arm clear of people and things?" for `none`. Only after a yes it finds the gate's clear token the way `phone pair` does (every token file the gate may have written, newest first) and sends the same release the console page sends (`POST /v1/release` with `tier: commission` and what was confirmed: `physical_estop_verified: true` for a hardwired E-stop only, else `stop_means_confirmed: "<kind>"`). The gate checks the body against the declared kind: for a robot with no hardwired E-stop it refuses `physical_estop_verified: true` (that claim would not be true), and while the stop means cannot be used (for example `none` with no reason) it keeps the HOLD until a person runs `robot-gate stop-means set`. The token is never shown, saved or put in argv. Releasing the HOLD does not turn the motors on. It ends with the bring-up list and the next step.

Agents engage a HOLD; people release it. This command and the Cell Console's Release (with the clear token the person types) are the only ways to release one. No MCP tool releases a HOLD: the Workbench's `app_clear_software_hold` and the Python MCP server's `robot_estop` never send `POST /v1/release`, and the Workbench's live bridge never reads the clear token file or `GRAFT_CLEAR_TOKEN`. The Workbench clears its own latch only after the gate has recorded a release newer than that latch.

### Declaring the red E-stop (`robot-gate estop add`)

A step for a person at the robot. It asks the E-stop's name and where it is (or `--label` and `--location`), writes it to `safety.estop.devices` in `ROBOT.md` and re-signs it with the cell key. A device whose location still starts with "TODO" is filled in instead of adding a second one. It refuses while the robot is armed or in full auto, and when `ROBOT.md` is not signed or its signature does not verify before the change (re-signing would sign a change nobody checked; `robot-gate sign` is your own act for that). It reads `ROBOT.md` once and checks that same text. After your answers it reads the file again and refuses when anything changed meanwhile ("ROBOT.md changed while you were typing. Nothing was changed."), so a phone enrolled or an approver removed during the prompts is never lost or brought back. It signs the new text in memory, checks the new signature, and replaces the file in one step, holding the manifest lock (`.robot-gate/manifest.lock`) that the gate's enrollment, `robot-gate sign`, `init` and the commands that write a new cell (`packs install`, `onboard`, `handover`, the MCP scaffold) also take; a failure leaves the file as it was. A lock file that is a symbolic link is refused: ".robot-gate/manifest.lock is a symbolic link. Replace it with a plain file. Nothing was changed." A location starting with "TODO" is asked again: it would not count as declared. Declaring an E-stop voids the live check and the E-stop statement.

### The robot's stop means (`robot-gate stop-means set`)

Not every robot has a hardwired red E-stop, and not every robot needs one: under EU 2023/1230 Annex III 1.2.4.3 an emergency stop is not required where it would not lessen the risk, and the manufacturer or integrator decides that in the risk assessment. `ROBOT.md` records the decision:

```yaml
safety:
  stop_means:
    kind: none                # hardwired_estop | power_switch | battery_or_unplug | none
    reason: "Small desk arm; the servos stall under 1 N at the gripper"   # required for none, not TODO
    decided_by: "Craig"
    decided_at: "2026-12-17"
```

A missing `stop_means` means `hardwired_estop`: every existing cell keeps exactly today's steps (`safety.estop.devices`, `robot-gate estop add`, the E-stop statement). `safety.estop.devices` stays the list for the hardwired kind and is kept, unused, for the others. An unknown kind, or `none` with no reason (or one starting with TODO), cannot be used: nothing counts as declared, no statement can be signed and nothing can be armed until a person fixes it.

`robot-gate stop-means set --dir <cell>` is a step for a person at the robot, and the only way the gate's tools write this field. It shows what `ROBOT.md` records now, asks how a person stops this robot (1-4, or `--kind`), the reason (required for `none`, or `--reason`) and who decided (or `--by`), shows the sentence it will record and asks for a yes. Then it writes `safety.stop_means` and re-signs `ROBOT.md` exactly as `robot-gate estop add` does (the manifest lock, a verified first read, the same bytes again before the write, signed in memory, one atomic replace). It refuses without a terminal, in an AI agent session, and while the robot is armed or in full auto. Changing the stop means voids the live check and the stop statement. No HTTP route, MCP tool or agent path changes it. A software HOLD is never a stop means.

`GET /v1/ready` and `GET /v1/status` carry `stop_means` (`kind`, `reason`, `decided_by`, `decided_at`, `usable`, `problem`, `sentence`, `statement_version`, `statement_text`, `release_question`). The signed statement record, the compliance bundle (manifest, dossier, integrator checklist) and the digital instructions state the kind in plain words, and for `none` the reason and who decided, for example "No stop device. Owner's decision: Small desk arm; the servos stall under 1 N at the gripper (Craig, 2026-12-17)." For a robot with no hardwired E-stop the digital instructions replace the E-stop steps with the declared stop means. The gate records what a person declared; whether it is enough is the manufacturer's or integrator's decision. The gate is software with no safety rating (0 PL/SIL).

The phone signs a kind-specific statement for any kind other than the hardwired E-stop: statement version `stop-means-1`, whose `tool_args` (bound by the approval) carry `stop_means_kind` and `statement_sha256`, the SHA-256 of the exact words shown in `parameters.statement`. The gate rebuilds both from the signed `ROBOT.md` when the signature arrives, so a statement made for one kind (or one reason) never counts for another.

### Phone link

The phone link is robot-gate's own HTTPS listener for paired phones on this network. It runs as its own process and service (`robot-gate-phone.service`), separate from the gate.

```bash
robot-gate phone on        # Turn the phone link on: make its certificate, start its service, print the address phones use
robot-gate phone off       # Turn the phone link off. Phones can no longer reach this robot, including their HOLD button
robot-gate phone status    # Show whether the phone link is on, its address, the paired phones and the approvers (public facts only)
robot-gate phone remove ID # Revoke a phone's access. It can still send HOLD. Its approver key stays in ROBOT.md (a person at the robot only)
robot-gate phone serve     # Run the phone link in the foreground (what its service runs)
```

What it guarantees:

- It talks only to the gate on `http://127.0.0.1:<port>` (`--gate-port`, default 8785). No option or environment variable points it anywhere else. It refuses a gate served with TLS. Before it sends a bearer or the clear token it checks that the process on that port belongs to the same user.
- It listens on the LAN address of the default route, port 8795. It never listens on `0.0.0.0` or `::`. By default it does not use an address in the tailnet range (100.64.0.0/10) or on an interface whose name marks a VPN, tunnel or container (such as `wg`, `tun`, `tailscale` or `docker`). It cannot recognise every VPN by name, so check the address `phone on` prints. `--bind ADDRESS` listens where you say. The address phones are given must lead to the address it listens on; `phone serve` refuses one that does not, as `phone on` does.
- It answers an exact list of routes and refuses everything else with 404, before the gate sees it. Bodies are checked against an allowlist per route.
- A software HOLD (`POST /v1/hold`, `POST /v1/estop`) needs no bearer and is never rate limited. Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.
- Every other route needs a paired phone's bearer. The link checks it against the gate's bearer file on every request, so a removed phone is refused from its next request. Through the link, a phone whose pairing is not finished can only read `GET /v1/ready`.
- Pairing goes through the link only while `robot-gate phone pair` has a window open. A wrong code is answered by the link itself and never reaches the gate; the right code is forwarded once and the window closes.
- Its certificate is kept in `<cell>/.robot-gate/phone/` and reused. `phone on --new-certificate` replaces it, and then every phone must pair again.
- `phone off` refuses while a gate the link can forward to says the robot is armed or in full auto: "The robot is armed. Disarm it or press HOLD first." It asks the gate the running link names (its `listen.json` and its unit), the one named in the folder you give, and a `--gate-port` you give other than the default (the default 8785 only when nothing else names a port). It also refuses when something listens on one of those ports and does not say. With nothing listening on any of them it turns the link off. When the gate that made it refuse is not the one you asked about, the refusal names it and says whether the running link or the folder you gave named it.
- `phone status` says "on" only when a stop from a phone reaches the gate: the link must forward to the gate asked about, and a gate must answer there.
- `phone status` and `phone list` show how the gate treats each device: `paired`, `waiting` (its match code was not typed yet), `removed`, or `0.8.0` (paired by a gate older than 0.9.0). A `0.8.0` phone keeps its reads and its HOLD button and is not counted as paired; `phone pair` goes on to the QR for it without asking. A `0.8.0` row that stays after the phone has paired again is a record no pairing can match: remove it with `robot-gate phone remove` and its id.
- `phone on` refuses while a secret folder or file of the cell is open to group or others. At a terminal it offers to close it; otherwise it prints the exact `chmod` line.

A gate run as its own user (the hardened setup in [docs/GATE_HOST_HARDENING.md](../docs/GATE_HOST_HARDENING.md)) cannot use `phone pair`, `phone on`, `go-live` or `estop add` in this release: they refuse a gate held by another user, and no phone pairs through the link in that setup. The separate user is what stops a hostile agent running as your own user; today you choose between that and the phone flow.

`phone on`, `phone off` and `phone status` never start, stop or restart the gate. To run the link as a separate, walled-off user, see [docs/GATE_HOST_HARDENING.md](../docs/GATE_HOST_HARDENING.md#the-phone-link).

## Quickstart (`uv` / `uvx` First)

```bash
# 1. Instant 10-second ROS 2 + compliance demo (zero ROS install needed):
uvx robot-gate demo --ros2

# 2. 3-click LLM-to-Robot starter kit (Claude, Antigravity, Codex, Gemini, MLX, Gemma 4):
uvx robot-gate connect --client claude --robot ur5e --env industrial --out ./my-cell

# 3. Install locally as a persistent CLI tool (or with Cell Console FastAPI server):
uv tool install --upgrade "robot-gate[server]"
# Install companion RRF core CLI tools with executable shims:
uv tool install robot-md-gateway --with-executables-from robot-md
```

### Guided Cell Onboarding, ROS 2 Bridge & Compliance Pack

```bash
# Guided offline self-serve onboarding wizard (6 personas: cnc, lab, oem, benchtop, ehs, ros2)
robot-gate onboard --persona ros2 --quick --out ./my-cell --non-interactive
# Or add ROS 2 launch bundles to any persona with `--with-ros2`:
robot-gate onboard --persona cnc --with-ros2 --quick --out ./my-cnc-cell --non-interactive

# Run the 4-stage deterministic pre-flight gate and sign gate_receipt.json
robot-gate check --dir ./my-cell --sim-only

# Generate ROS 2 launch bundle or inspect shadow mode (L0_OBSERVE zero physical republish)
robot-gate ros2-bridge --dir ./my-cell --generate-bundle ./my-cell/ros2 --stack ur
robot-gate ros2-bridge --dir ./my-cell --mode shadow

# Generate & offline-verify the evidence pack (for an ISO 10218:2025 & EU 2023/1230 review)
robot-gate compliance-pack --dir ./my-cell --out ./my-cell/.robot-gate/compliance/graft-compliance-pack.zip
robot-gate compliance-pack --verify ./my-cell/.robot-gate/compliance/graft-compliance-pack.zip

# Opt-in Hosted Fleet Receipt Vault sync (zero network calls when GRAFT_VAULT_API_KEY is unset)
robot-gate vault push --dir ./my-cell
robot-gate vault status

# Verify audit ledger & explain failures
robot-gate verify-audit --dir ./my-cell
robot-gate why --dir ./my-cell
```

### Change records (`robot-gate change`, draft format 0.1)

Every change to a cell (a new tool, a replaced servo, tighter or looser limits, a new task, a removed test case, a software update) gets one signed change record. Each record says what changed, whether each limit got stricter or looser, whether the checks still pass, and a verdict: `baseline` (first record), `review` (a person must look before the cell runs) or `blocked` (the checks fail). Records are hash-chained, so editing or removing one later shows up.

```bash
robot-gate change --dir ./my-cell            # record what changed and re-run the checks
robot-gate sign --dir ./my-cell              # after you edit ROBOT.md on purpose, re-sign it with the cell's key
robot-gate change log --dir ./my-cell        # newest first
robot-gate change verify --dir ./my-cell     # check every signature and the chain
```

A record lists facts. It does not decide whether a change is a substantial modification under EU 2023/1230 Art. 3(16); the manufacturer, integrator or their consultant decides that. Change records are kept by software outside the safety-related control system (0 PL/SIL) and cover changes such as AI models, prompts, task programs, software limits and tools. They are not the tracing log that Annex III 1.2.1(f) requires; that log belongs to the safety-related control system.

**Foreseen changes.** Art. 3(16) only counts changes the manufacturer did not foresee. Whoever writes the cell's risk assessment can declare, in a signed `foreseen_changes.yaml`, which changes it covers: tighter limits, a list of tools with their payloads, re-measuring the same hardware, task files under given paths, added test cases, minor software updates. A change that matches gets the verdict `inside`; anything else is `review`, and a named person confirms or rejects it. Changing the file itself always needs a person. The file can be signed with the integrator's own key (set `foreseen_public_key_path` in gate.yaml).

```bash
robot-gate foreseen init --dir ./my-cell     # a starting file built from the cell as it is now; edit it
robot-gate foreseen sign --dir ./my-cell     # or --key integrator.key.json --kid integrator-1
robot-gate change --dir ./my-cell            # inside / review / blocked
robot-gate change confirm 4 --by "Name" --note "why"   # or: change reject 4 --by "Name"
robot-gate change status --dir ./my-cell     # exit 0 only if the cell may run as it is now
```

**Prompts and models.** A `behaviour.yaml` in the cell lists where the robot's behaviour comes from: prompt files, model ids, policy files. Each change to one is its own change record (`behaviour` kind). A foreseen-changes rule such as `{kind: behaviour, sources: [prompt, model], requires: [envelope_unchanged]}` makes a new prompt or model `inside` as long as the limits did not change in the same record; a prompt change together with a limit change goes to a person. The gateway cannot see which model sends a command, so this file is a declaration a person keeps true.

```yaml
# behaviour.yaml
sources:
  - {name: system prompt, kind: prompt, path: prompts/system.md}
  - {name: planner, kind: model, id: claude-opus-5-5}
```

**Holding motion until the records allow it.** robot-md-gateway can run a command before every request that moves and refuse the motion unless it exits 0. Point it at the change records and the gateway refuses motion requests while a change is unrecorded, waiting for a person, or blocked. Stops are never held. This is a software check (0 PL/SIL), not a safety function.

```bash
ROBOT_MD_MOTION_PRECHECK="robot-gate change status --dir /opt/robot-gate/cell --json" robot-md-gateway serve ...
```

`robot-gate serve` (the gate a phone pairs with) can do the same. Add one line to the cell's `gate.yaml` and restart the gate:

```yaml
hold_motion_on_open_changes: true
```

With it on, the gate refuses everything that would move the hardware while `robot-gate change status` is not OK: live moves, live gripper commands, live plans and sequences, arming the motors, trust promotion and full auto. It also draws no approval card on the phone for them. The refusal has the code `CELL_CHANGE_HOLD`: the cell changed and the change is not recorded or is waiting for a person. Run `robot-gate change status`. The reason from `change status` comes with it. The check runs at every approval and again right before anything is written to the servo bus, so a change made after a person approved a move still stops it. A sequence that is running stops at its next step.

These are never held: HOLD, E-stop, `software_hold`, disarming, simulation moves, dry runs and status reads.

`GET /v1/status` and `GET /v1/ready` have a `change_hold` object (`enabled`, `held`, `ok`, `reason`, `next_step`) so the phone can show why the arm will not move, and `robot-gate go-live --check` shows a line for it. Status reads reuse a result for up to 2 seconds; moves read the change records each time (about 15 ms on a Raspberry Pi 5 for a small cell).

To turn it on for a cell:

1. Run `robot-gate change --dir ./my-cell` so the cell has a record to compare with (with no records the gate holds motion).
2. Add `hold_motion_on_open_changes: true` to `gate.yaml`. That edits a watched file, so run `robot-gate change` again (and `change confirm N --by NAME` if it asks for a person) and re-run the live check.
3. Restart the gate. It reads the setting only when it starts, so editing `gate.yaml` while it runs does not turn the hold off.

The default is off, and a cell without the line behaves as before. Only `true` or `false` is accepted; any other value stops the gate from loading `gate.yaml`. Some things the gate does itself also change the cell, for example pinning a new approver in ROBOT.md or recording a new rest pose in `hardware_profile.json`. With the hold on, record those with `robot-gate change` too before the arm moves again.

### Cell passports, the public log, signer keys, the known-failure list and shared zones (0.2.4 to 0.2.7)

A cell passport (`GRAFT_CELL_PASSPORT.json`) is one signed file per robot cell: who commissioned it,
which limits file it runs, and the hash of the passport it replaces. `robot-gate compliance-pack`
writes one into each evidence pack. Anyone you send it to can check it, offline, with no account:

```bash
# Check a passport someone sent you (get the signer's public key from them separately)
uvx robot-gate passport verify GRAFT_CELL_PASSPORT.json --key signer.pub.json

# Or in a browser, nothing uploaded: https://graftrobotics.ai/verify/

# Add a passport you made to the public log (keeps only its hash, key id, revision links and time)
uvx robot-gate passport log GRAFT_CELL_PASSPORT.json --key signer.pub.json

# Publish your signing key on your website as an RRF RCAN key set (/.well-known/rcan-keys.json),
# with a proof only your key can make, and add your domain to the signer directory
uvx robot-gate passport signer-file --private-key .robot-gate/keys/robot_gate.key.json --domain your-domain.com --org "Your Company" --out rcan-keys.json
uvx robot-gate passport register-domain your-domain.com

# Check a passport and see when it was first logged
uvx robot-gate passport verify GRAFT_CELL_PASSPORT.json --key signer.pub.json --check-log
# Or without --key: --check-log takes the key from the signer directory and names the website

# Compare your cell with the list of failure modes we have reproduced (offline)
uvx robot-gate registry check --dir . --fail-on-critical

# Strip names, addresses and coordinates locally, then decide whether to send it to us
uvx robot-gate registry export-anon --deny-code NON_FINITE_COMMAND --embodiment so_arm101 --out draft.json
```

`robot-gate interop` adds signed, short-lived zone leases so robots from different makers can share
a work zone; a lease that runs out puts the zone back to keep-out. None of this is a safety function:
the software is not an emergency stop and carries no PL or SIL rating.

### Cloudflare-Native CI, Local Pre-Commit Hook & `systemd` (Zero GitHub Actions)

Graft Robotics enforces a **Zero GitHub Actions** policy. Run deterministic pre-flight verification locally, in Cloudflare Workers/Pages Builds, or via `systemd`:

```bash
# Local / Cloudflare-native CI gate + compliance pack verification
WORKSPACE_DIR=./my-cell bash robot-gate/ci/cloudflare-build.sh

# Install local git pre-commit hook (runs `robot-gate check --sim-only`)
robot-gate install-hook --dir ./my-cell

# Run the gate as your own systemd user unit and start it now
robot-gate install-systemd --user-unit --dir ./my-cell --now

# Or generate a system unit file for another service user (zero hardcoded user paths)
robot-gate install-systemd --dir /opt/graft-cell --port 8785 --user robot --out /tmp/robot-gate.service

# Start the offline on-robot Graft Cell Console UI (starts in L0_OBSERVE, motors locked)
robot-gate serve --dir ./my-cell --host 127.0.0.1 --port 8785
```

### Portable RoboCurve SET Verification (`robot-gate set`) & CapEx Planner (`robot-gate plan`)

```bash
# Simulated L0_OBSERVE rehearsal for all 6 SET tasks on SO-ARM101 (zero physical motion)
robot-gate set --arm so_arm101_home --task all --json

# Evaluate a Haas VF-2 shop and recommend highest-ROI upgrades under $25,000
robot-gate plan --acquired haas_vf2 --budget 25000 --hourly-rate 110 --shifts 2.0 --recommend --json
```

---

## MCP Integration (Built-in Harness + Full Graft Plugin `v0.5.0`)

- **Built-in zero-dependency stdio server (`robot-gate mcp`):** Exposes **11** local harness JSON-RPC 2.0 tools directly against any `ROBOT.md` cell (`robot_get_status`, `robot_run_gate_check`, `robot_dry_run_plan`, `robot_execute_plan`, `robot_freeze_skill`, `robot_estop`, `robot_verify_audit`, `compliance_pack`, `ros2_generate_bundle`, `vault_status`, `connect_agent`). Print a drop-in MCP config snippet with:
  ```bash
  robot-gate mcp-config --dir ./my-cell
  robot-gate mcp --dir ./my-cell
  ```
- **Full `graft-robotics` Plugin (`v0.5.0`, Antigravity / Claude Code / Codex / Gemini CLI / Apple MLX / Gemma 4):** Exposes **19 tools**, **7 operational playbooks** (including `/ros2-compliance-audit`), **5 resources**, and **4 fail-closed form elicitations** covering ROS 2 boundary verification, ISO 10218:2025 / EU 2023/1230 evidence packs, the 6-family Hand HAL, Semantic-to-Deterministic Ratchet, opt-in Cloudflare D1 Fleet Vault status, and 3-click `/connect/` agent kits.

---

## Local & Docker Wheel Packaging (Zero GitHub Actions)

Build release wheels for both `graft-core` (Rust PyO3 via `maturin build --release`) and `robot-gate` (`uv build`) locally or inside a reproducible `manylinux` container:

```bash
./scripts/build_wheels.sh
# Print reproducible manylinux Docker build command:
./scripts/build_wheels.sh --docker-cmd
# Pure-Python robot-gate wheel/sdist only:
./scripts/build_wheels.sh --skip-rust
```

---

## Verification & Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 uv run --no-sync pytest -q
# Rust hot-path spatial kernel + monotonic watchdog unit tests:
cargo test --manifest-path ../graft-core/Cargo.toml
```

Covers signed manifest provenance (ML-DSA-65 + Ed25519), Rust `graft-core 0.1.0` swept-path & voxel meshing + `bounded-embodiment` RFC 8785 JCS hashing, ROS 2 `ROS2BoundaryGate` / `ROS2GateNode` interception & launch bundles, ISO 10218:2025 & EU 2023/1230 compliance pack generation & fail-closed offline verification, opt-in Hosted Fleet Receipt Vault sync, 6-family Hand HAL physics & ATC spindle interlocks, Semantic-to-Deterministic Ratchet monotonicity, hard receipt latch enforcement, Cell Console APIs, `robot-gate demo --ros2`, `robot-gate onboard`, `robot-gate install-systemd`, `robot-gate set`, `robot-gate plan`, and end-to-end CLI workflows.
