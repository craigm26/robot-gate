---
description: Run the HearAura x Graft Robotics no-implant assistive workflow (head aim, Vision Pro eye-gaze, iPhone TrueDepth, OpenGlasses IMU, or on-device captions) gated by Graft Robotics Envelope 0.2 pre-flight checks.
argument-hint: "<assistive goal, e.g. 'open the fridge', 'bring water', 'pair hearaura.app/graft', or 'bob ready'>"
---

# HearAura x Graft Robotics - No-Implant Assistive Workflow

Goal: `$ARGUMENTS`

- **Boundary (`0 PL/SIL` & Hardwired ISO 13850 E-Stop):** Software intent capture (HearAura captions, OpenGlasses BLE head IMU, iPhone TrueDepth face micro-gestures, Apple Vision Pro eye-gaze + pinch, browser webcam head aim), 5-stage Envelope 0.2 swept-path checks, and `software_hold` carry **0 PL/SIL** functional-safety credit. They never widen signed `ROBOT.md` bounds, never override deterministic `DENY`, and never replace physical guarding or a hardwired **ISO 13850** emergency stop within immediate reach.
- **1. Check cell & starting posture (`L0_OBSERVE`):** Call `get_cell_status` to confirm the signed cell (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519), active trust tier (defaults to read-only `L0_OBSERVE`), and local `robot-gate` (`:8785`) health. Share the interactive HearAura mashup URLs when helpful (`https://hearaura.app/graft`, `https://hearaura.app/no-implant`, and the native iOS/iPadOS/macOS/Vision Pro deep link `hearaura://graft`, which works in HearAura builds that include Graft Assist).
- **2. Translate non-invasive intent (zero IK, fail-closed stop):** Treat any spoken/captioned `"stop"`, `"hold"`, `"freeze"`, or rapid head-shake as an immediate `software_hold(reason: "hearaura_stop")`. Never ask the user for raw joint angles or XYZ coordinates; translate goals (`open fridge`, `bring water`, `bob ready`, `inspect mat`, small bounded nudges) into `propose_motion` via `target_mark` + `action`, `pose`, `relative_m`, or `steps`.
- **3. Preview first (`propose_motion`), then human-confirmed execution:** Present the inline Motion Approval card (verdict `ALLOW`/`DENY`, swept clearance, `planHash`, and keep-out margins) in 2-4 plain-English lines. On `DENY`, stop with zero motor movement. In `L1_ATOMIC` (`L1_ATOMIC_ASSIST` in the trust API) or higher with clear workspace line-of-sight and the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one), execute only via `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`.
