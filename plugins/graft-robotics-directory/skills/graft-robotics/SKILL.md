---
name: graft-robotics
description: Use when a robot cell has a robot-gate workspace (ROBOT.md plus gate.yaml), or the user asks about robot-gate, Graft Robotics, pre-flight checks before robot motion, gate receipts, signed change records, or an evidence pack for ISO 10218:2025 or EU 2023/1230. Explains what robot-gate checks and what it doesn't, which commands are read-only, and which ones the person at the cell runs themselves.
---

# robot-gate (Graft Robotics)

robot-gate is an open-source command-line tool that checks a robot cell before motion and keeps a signed record of what was checked. A cell's workspace holds `ROBOT.md` (what the robot is and its declared limits), `gate.yaml` (which checks run) and `.robot-gate/` (keys, receipts and the audit log). Docs: https://graftrobotics.ai/docs/.

## What it is and isn't

- It is a software check and an audit trail. It claims no Performance Level (ISO 13849-1) or SIL. It never replaces a hardwired ISO 13850 emergency stop, safety relays, interlocks, or the cell's risk assessment (ISO 12100, ISO 10218-2). Say this whenever you report a result that someone might read as "safe to run".
- A passing check means the cell matches what was declared and signed. Whether the declared limits are adequate is the integrator's decision.
- Change records list changes outside the safety-related control system (AI models, prompts, task programs, software limits, tools) to support the integrator's own Art. 3(16) decision. They are not the Annex III 1.2.1(f) tracing log, which belongs to the safety-related control system, and they never decide whether a change is a substantial modification.
- A `--sim-only` check validates the baseline and simulation; it says nothing about the live arm.

## Installing

The person installs robot-gate themselves, as https://graftrobotics.ai/docs/#quickstart says (it is the `robot-gate` package on PyPI). Don't install it for them. Check it is present with `robot-gate --version`; this plugin was written against 0.5.x.

## Commands you may run

These read files and print results. They don't touch hardware or change the workspace, so you may run them when the user asks about a cell:

- `robot-gate verify --dir <cell>`: checks ROBOT.md, envelope.json and the audit log offline.
- `robot-gate why --dir <cell>`: explains the latest gate receipt's failures and the files that changed.
- `robot-gate verify-audit --dir <cell>`: checks the hash-chained audit log.
- `robot-gate change status --dir <cell>`: checks whether unrecorded changes exist and whether the cell may run.
- `robot-gate change verify --dir <cell>` / `robot-gate change log --dir <cell>`: verifies signed change-record signatures and lists the change chain under `.robot-gate/changes/`.
- `robot-gate compliance-pack --verify <pack.zip>`: checks an evidence pack offline.
- `robot-gate stack`: lists which components are active (core vs. opt-in layers).

Report what the command printed. A failure is a result to explain, not something to work around.

## Commands the person runs

Give these to the user to run at the cell. Don't run them yourself, even if asked: they create or use signing keys, write signed records, or reach hardware.

- `robot-gate init --dir <cell> --preset <so-arm101|ur5e|fairino-fr5|xarm6|asimov-1> --sign`: creates ROBOT.md, gate.yaml and a signing key (ML-DSA-65 + Ed25519).
- `robot-gate check --dir <cell> --sim-only`: the four-stage check without the live bus. `--live --port <port>` probes the arm.
- `robot-gate change --dir <cell>`: records what changed since the last record, re-runs the checks and signs the change record. For records requiring human review, run `robot-gate change confirm <N> --dir <cell> --by "<name or role>" --note "<why>"` (or `reject <N>`).
- `robot-gate sign --dir <cell>`: re-signs ROBOT.md after an intended edit.
- `robot-gate compliance-pack --dir <cell> --out <pack.zip>`: builds the evidence pack.

Never skip a check to get a pass (`check --skip-change-check`, `change --no-gate`). If the user wants to, tell them what the flag bypasses and leave the decision with them.

## Rules

- Never print, read aloud or copy private keys from `.robot-gate/`, or any API key from the environment.
- Never edit ROBOT.md limits, gate.yaml or envelope files to make a check pass. Propose the edit, say what it loosens, and let the person decide and re-sign.
- Never describe robot-gate, a gate receipt or an evidence pack as certification, compliance or a safety rating. The pack is evidence for a reviewer; the reviewer decides.
