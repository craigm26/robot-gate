---
name: hearaura-assist
description: Pair HearAura non-invasive human intent (on-device captions, OpenGlasses BLE head IMU, iPhone TrueDepth, Apple Vision Pro eye-gaze + pinch, or hearaura.app/graft webcam head aim) with Graft Robotics deterministic Envelope 0.2 pre-flight checks, local robot-gate (:8785) cells, and read-only remote viewing with a group HOLD.
---

# HearAura x Graft Robotics Assistive & 1:N Supervisory Control

Use this skill when connecting HearAura (`https://hearaura.app/graft`, `https://hearaura.app/graft/story/`, or native `hearaura://graft` on iOS, iPadOS, Apple Silicon macOS, and Apple Vision Pro) with a local Graft Robotics cell, or a line of cells, in Claude Code, Claude Desktop, or Antigravity.

## Mandatory Safety Boundary (`0 PL/SIL`)

- Every non-invasive intent sensor (captions, OpenGlasses IMU, webcam head pose, TrueDepth face gestures, Vision Pro gaze), every 5-stage Envelope 0.2 swept-path check, `ShopSwarmBoard`, and cell/segment `software_hold` provides **0 PL/SIL** functional-safety credit.
- Every cell starts in read-only **`L0_OBSERVE`** (motors locked; restart is never resume). Never energize motors or escalate trust tiers without explicit human confirmation, cryptographic RCAN `AUTHORIZE` (`HoldToApproveButton >= 500 ms`), and the stop means declared in `ROBOT.md` and confirmed by a person (a hardwired **ISO 13850** E-stop where the risk assessment calls for one), or a verified hardwired **ISO 13849-1** safety-PLC interlock / badged on-site safety attendant.
- `robot-gate` (`:8785`) remains the sole owner of physical servo/actuator buses. Never bypass `robot-gate` via raw serial writes, TCP `:7788`, `ros2 topic pub`, or direct `DeviceLayer` calls.

## Local-LAN Physical-Presence Pairing Workflow

1. **Inspect cell readiness (`L0_OBSERVE`):** Call `get_cell_status` and (when cameras are attached) `get_scene_marks(captureCamera: "both" | "all", includeServos: true)`.
2. **Check that the cell's gate runs (HearAura web/iOS/macOS/Vision Pro need it):**
   ```bash
   robot-gate status --dir <cell> --json
   ```
   Give the person its one next step. Do not start a gate without the cell's folder, and never a second one. The gate allows CORS + Private Network Access from `https://hearaura.app`, `https://hearauraapp.com`, and `https://graftrobotics.ai` (`allow_credentials=False`, token-gated admin/clear routes enforced). On macOS/iOS/Vision Pro Safari, use an `https://` bridge or native `hearaura://graft` over local Wi-Fi / Bonjour `.local`.
3. **Fail-closed stop priority:** Any `"stop"`, `"hold"`, `"freeze"`, jaw-open, or rapid head-shake immediately calls `software_hold`.
4. **Two-step zero-IK motion:** Map spoken or gazed intent to `propose_motion` (`target_mark` + `action`, `pose`, `relative_m`, or `steps`), review the inline Motion Approval card (`ALLOW` / `DENY` + `planHash`), and to run an `ALLOW` plan call `execute_verified_motion(planHash)`. On a real cell a card then waits on the phone for 30 seconds: tell the person at once, call it again with the same `planHash`, and read `approval.state` (`waiting`, `moved`, `refused_on_phone`, `expired`, ...). Say "moved" only when it is `moved`. A plan with several waypoints is one card for each. On a practice cell it is a simulation; send `humanConfirmed` and `estopVerified` only when the person has said so.

## Remote-NOC `L0_OBSERVE` & Scoped Segment `HOLD` Posture (only when the person asks for it)

When supervising factory lines or datacenter pods remotely (1:N fleet over mTLS ZTNA / non-LAN links without physical-presence E-stop reach):

1. **Strict `L0_OBSERVE` Read-Only Supervision:** Never fake physical E-stop reach over a WAN. Remote-NOC sessions (`session_mode="remote_noc_observe"`) may inspect scoped topology (`get_cell_status(scopeUri: "scope://dc-ia/hall-2", includeSwarmBoard: true)`), live SensorFabric/Redfish state, camera/ToF views (fail-closed `T4_CAM_FREEZE` if frame age > 1000 ms), and `ShopSwarmBoard` (`/v1/swarm/board`), while live actuation and `L1+` trust promotion remain strictly denied (`403 ERR_REMOTE_ACTUATION_DENIED`) unless backed by a verified hardware safety-PLC interlock or badged on-site attendant.
2. **Hierarchical Scope URI Isolation:** Target either an entire hall (`scope://dc-ia/hall-2`) or an isolated row/aisle (`scope://dc-ia/hall-2/pod-a/row-3`) without disturbing unrelated rows.
3. **Immediate Scoped Segment `HOLD` (`0 PL/SIL`):** Call `software_hold(scopeUri: "scope://dc-ia/hall-2/pod-a/row-3", reason: "HOLD_PINCHED_FIBER")` to propagate unauthenticated `POST /v1/hold` to every matching cell and `POST /v1/swarm/hold` to the swarm board, returning a per-cell `0 PL/SIL` receipt and audit record. Software Segment `HOLD` never substitutes for hardwired ISO 13850 E-stops; any delivery failure requires immediate on-site physical E-stop action.
