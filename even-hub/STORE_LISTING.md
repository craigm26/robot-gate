# Even Hub Store Listing & Submission Guide (`Graft Assist v0.2.0`)

Ready-to-paste metadata and CLI commands for publishing **Graft Assist** (`ai.graftrobotics.graftassist`, `v0.2.0`) to [hub.evenrealities.com](https://hub.evenrealities.com/).

## Portal Listing Fields

- **Package ID:** `ai.graftrobotics.graftassist`
- **App Name (12 / 20 chars max, no "Even"):** `Graft Assist`
- **Version:** `0.2.0`
- **Tagline (49 / 50 chars max):** `G2 + R1 Ring Voice, Microduck & Fleet Hub (0 PL)`
- **Icon:** `assets/icon-24x24.png` (24x24 RGBA PNG, opaque `#F4F4F4` raster-aligned 2x2 blocks on transparent background)
- **Privacy Policy URL:** `https://graftrobotics.ai/privacy` (and `https://hearaura.app/privacy`)
- **Support / Source URL:** `https://github.com/craigm26/robot-gate`
- **Plain-Text Store Description File:** `store-description.txt` (under 2000 characters)

## Reviewer QA Notes (for Portal Review Form)

- **No hardware required:** Launches directly into the native Even OS `ListContainerProperty` **Home Command Hub** with an offline 4-robot Fleet Simulator, offline Watch Space Autonomy stepper, 5 Microduck thermal/radar scenarios, 6 Microduck dry-run presets, Voice Command console, and HearAura hard-of-hearing cards (never a black screen).
- **R1 Ring, Temple, Voice & Exit:** Scroll with R1 Ring or temple; click to enter/propose; double-tap returns to Home Hub, and double-tap on Home Hub invokes `shutDownPageContainer(1)` to open the native Even OS exit dialog.
- **Permissions used:**
  - `network`: optional local-network calls to user-configured `robot-gate` bridge / local LAN caption host only.
  - `g2-microphone`: actively toggles G2 glasses microphone via `bridge.audioControl(true, AudioInputSource.Glasses)` for live voice-activity metering and speaker-role display on the Voice screen.
  - `phone-microphone`: actively toggles phone microphone via `bridge.audioControl(true, AudioInputSource.Phone)` when the user selects Phone Mic.
- **Safety boundary:** Starts in `L0_OBSERVE` dry-run mode (zero actuation). Live execution requires explicit user toggles (physical stop means + Live Dispatch) plus two-step dry-run proposal and `>= 1.0 s` R1 Ring hold or verified IMU head nod. HOLD release stays at the robot terminal.

## Exact Upload Commands

```bash
cd /home/craigm26/projects/robot-gate/even-hub
npm test
npm run pack
npx evenhub upload release/graft-assist.ehpk -m "v0.2.0: Standalone G2 + R1 Ring Home Hub, Voice mic console, IMU head-nod confirm, ShopSwarm Fleet & wearing-aware Watch Space Autonomy, two-step Microduck & arm drive (0 PL/SIL)"
npx evenhub promote 0.2.0 --to beta
```
