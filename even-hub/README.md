# Graft Assist v0.2.0 for Even Hub (Even Realities G2 + R1 Ring)

Standalone, glasses-first **Even Realities G2 + R1 Ring + Voice** controller for **Pollen Robotics Microduck**, **multi-robot fleets (ShopSwarm)**, **Watch Space Autonomy**, **robot arms**, and **HearAura** accessibility (`@evenrealities/even_hub_sdk` `0.0.16`, packaged with `@evenrealities/evenhub-cli`).

> **Hardware Safety Boundary (`0 PL/SIL`):**
> - Software HUD checks, voice intent parsing, R1 Ring holds, IMU nod confirmations, wearing-aware autonomy heartbeats, and `Software HOLD (0 PL/SIL)` carry **0 PL/SIL** credit.
> - They never replace a hardware safety controller, physical guarding, or a hardwired **ISO 13850** emergency stop.
> - **Microduck hardware honesty:** Microduck has no hardware E-stop. Holding Select on the gamepad cuts torque and powers off; pulling the battery pack is the last resort. Software HOLD keeps a standing duck upright via `robot.stop` (never cuts torque mid-stand). Battery percent comes from the servo rail and sags under load.
> - **Default `L0_OBSERVE` dry-run:** Live two-step execution (`/v1/microduck/execute`, `/v1/plan/execute`) and live autonomy require explicit operator confirmation of physical stop means, Live Dispatch armed, a Step-1 dry-run proposal, and a `>= 1.0 s` R1 Ring hold or verified IMU nod.
> - **People release a HOLD at the robot:** HOLD-release (`/v1/release`, `/v1/hold/release`) and trust-promotion (`/v1/trust/promote`) routes are permanently blocked in the glasses plugin.
> - **Zero cloud audio & zero raw pixels:** Microphone PCM stays on device / local LAN; thermal summaries request `include_grid=false` (`<= 4096 B`).

## Quick Start

```bash
cd even-hub
npm install
npm test
npm run pack
```

- **Local dev server:** `npm run dev` (`http://127.0.0.1:5173`)
- **Official Even Hub Simulator:** `npm run sim`
- **Sideload QR to G2 (Developer Mode):** `npx evenhub qr --url http://<lan-ip>:5173`
- **Packed bundle:** `release/graft-assist.ehpk` (`v0.2.0`)
- **Store copy and upload flow:** [STORE_LISTING.md](STORE_LISTING.md) and [store-description.txt](store-description.txt)

## Surfaces on G2 Lenses (576 x 288 Monochrome) + R1 Ring

1. **Home Command Hub (`ListContainerProperty`):** Native Even OS scrollable list driven by the R1 Ring.
2. **Voice Command Console (`g2-microphone` + `phone-microphone`):** Live PCM RMS bar, speaker role (`Self`/`Other`), acoustic direction tag, on-device SpeechRecognition, quick voice phrases, and Priority-0 `"STOP"` / `"HOLD"` override.
3. **Fleet & Autonomous Go:** ShopSwarm robot roster & task board (`GET /v1/swarm/board`, `/v1/interop/status`, `/v1/sensors/fabric`), one-tap mission dispatch (`POST /v1/swarm/tasks`), Scoped Segment HOLD (`POST /v1/swarm/hold`), and Phase 2 Watch Space Autonomy Runner (`POST /v1/autonomy/runner`) with **wearing-aware deadman heartbeats** (`DeviceStatus.isWearing`).
4. **Microduck Thermal Radar:** 17-slot 110-deg Qwiic MLX90640 azimuth bearing bar, 8x8 ToF distance fusion, thermal trend sparkline, 7.0 V servo-rail guard, and fail-closed `UNTRUSTED` alerts.
5. **Microduck R1 Ring Drive:** 6 clamped presets (`microduck_facts` limits) with two-step `POST /v1/microduck/propose` -> `>= 1.0 s` R1 Ring hold (or optional `ImuReportPace.P200` head nod) -> `POST /v1/microduck/execute` when Live Dispatch is armed.
6. **Arm & Local `robot-gate`:** Local URL + optional local-only Operator Bearer Token, dry-run poses (`POST /v1/plan/dry-run`), and Envelope 0.2 practice checks.
7. **HearAura Companion:** High-contrast hard-of-hearing quick cards + optional local-LAN caption JSON stream.
