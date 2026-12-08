---
name: hearaura-assist
description: Pair HearAura non-invasive human intent (on-device captions, OpenGlasses BLE head IMU, iPhone TrueDepth, Apple Vision Pro eye-gaze + pinch, or hearaura.app/graft webcam head aim) with Graft Robotics deterministic Envelope 0.2 pre-flight checks and local robot-gate (:8785) cells.
---

# HearAura x Graft Robotics Assistive Control

Use this skill when connecting HearAura (`https://hearaura.app/graft`, `https://hearaura.app/graft/story/`, or native `hearaura://graft` on iOS, iPadOS, Apple Silicon macOS, and Apple Vision Pro) with a Graft Robotics cell in Claude Code, Claude Desktop, or Antigravity.

## Mandatory Safety Boundary (`0 PL/SIL`)

- Every non-invasive intent sensor (captions, OpenGlasses IMU, webcam head pose, TrueDepth face gestures, Vision Pro gaze), every 5-stage Envelope 0.2 swept-path check, and `software_hold` provides **0 PL/SIL** functional-safety credit.
- Every cell starts in read-only **`L0_OBSERVE`** (motors locked). Never energize motors or escalate trust tiers without explicit human confirmation, clear line-of-sight, and an immediately reachable hardwired **ISO 13850** emergency stop.
- `robot-gate` (`:8785`) remains the sole owner of physical servo actuation. Never bypass `robot-gate` via raw serial writes, `ros2 topic pub`, or direct `DeviceLayer` calls.

## Cross-Platform Pairing Workflow

1. **Inspect cell readiness (`L0_OBSERVE`):** Call `get_cell_status` and (when cameras are attached) `get_scene_marks(captureCamera: "both" | "all", includeServos: true)`.
2. **Start local bridge for HearAura web/iOS/macOS/Vision Pro:**
   ```bash
   uvx --from "robot-gate>=0.5.3" robot-gate serve --host 127.0.0.1 --port 8785
   ```
   `robot-gate serve` allows CORS + Private Network Access from `https://hearaura.app`, `https://hearauraapp.com`, and `https://graftrobotics.ai` (`allow_credentials=False`, token-gated admin/clear routes enforced). On macOS/iOS/Vision Pro Safari, use an `https://` bridge or native `hearaura://graft` over local Wi-Fi / Bonjour `.local`.
3. **Fail-closed stop priority:** Any `"stop"`, `"hold"`, `"freeze"`, jaw-open, or rapid head-shake immediately calls `software_hold`.
4. **Two-step zero-IK motion:** Map spoken or gazed intent to `propose_motion` (`target_mark` + `action`, `pose`, `relative_m`, or `steps`), review the inline Motion Approval card (`ALLOW` / `DENY` + `planHash`), and execute `ALLOW` plans only via `execute_verified_motion(planHash, humanConfirmed: true, estopVerified: true)`.
