# Even Hub Store Listing & Submission Guide (`Graft Assist`)

Ready-to-paste metadata and CLI commands for publishing **Graft Assist** (`ai.graftrobotics.graftassist`) to [hub.evenrealities.com](https://hub.evenrealities.com/).

## Portal Listing Fields

- **Package ID:** `ai.graftrobotics.graftassist`
- **App Name (12 / 20 chars max, no "Even"):** `Graft Assist`
- **Version:** `0.1.0`
- **Tagline (48 / 50 chars max):** `Microduck, HearAura & Graft Robotics G2 HUD (L0)`
- **Icon:** `assets/icon-24x24.png` (24x24 RGBA PNG, opaque `#F4F4F4` raster-aligned 2x2 blocks on transparent background)
- **Privacy Policy URL:** `https://hearaura.app/privacy` (and `https://graftrobotics.ai/privacy/`)
- **Support / Source URL:** `https://github.com/craigm26/robot-gate`
- **Plain-Text Store Description File:** `store-description.txt` (under 2000 characters)

## Reviewer QA Notes (for Portal Review Form)

- **No hardware required:** Opens directly into the offline **Microduck Thermal HUD** (`L0_OBSERVE` simulation) with 5 interactive Microduck scenarios (hotspot, cold leak, 360-JEPA human intrusion, 6.9 V servo-rail guard, and fail-closed I2C fault) plus 6 dry-run move presets, SO-ARM101 Practice Cell, and HearAura hard-of-hearing quick cards (never a black screen).
- **Gestures:** Tap or scroll to cycle scenarios/presets/cards; open the G2 contextual menu (7 items) to switch views or trigger Software HOLD (0 PL/SIL); long-press triggers Software HOLD (0 PL/SIL); double-tap on the main screen invokes `shutDownPageContainer(1)` to open the native exit dialog.
- **Network permission:** Used only when the user enters their own local `robot-gate` URL or local LAN caption JSON URL on the phone screen and taps Save. No external cloud services are contacted.
- **Background behavior:** Uses lightweight state updates and remembers saved URLs and active mode across launches via `setLocalStorage`.

## Exact Publish Commands

```bash
cd /home/craigm26/projects/robot-gate/even-hub

# 1. Build, test, and pack .ehpk
npm test
npm run pack

# 2. Preview in the official Even Hub Simulator
npm run dev &
npm run sim

# 3. Sideload to physical G2 in Developer Mode (QR code)
npx evenhub qr --url http://<your-lan-ip>:5173

# 4. Log in to hub.evenrealities.com once interactively
npx evenhub login

# 5. Create app + initial Draft build on Even Hub with validated 24x24 icon
npx evenhub create release/graft-assist.ehpk \
  --name "Graft Assist" \
  --tagline "Microduck, HearAura & Graft Robotics G2 HUD (L0)" \
  --description-file store-description.txt \
  --icon assets/icon-24x24.png

# 6. Promote to Beta and test on physical G2 before clicking Submit in hub.evenrealities.com
npx evenhub promote 0.1.0 --to beta
```
