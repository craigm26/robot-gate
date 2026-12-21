# Even Hub Store Listing & Submission Guide (`Graft Assist`)

Ready-to-paste metadata and CLI commands for publishing **Graft Assist** (`ai.graftrobotics.graftassist`) to [hub.evenrealities.com](https://hub.evenrealities.com/).

## Portal Listing Fields

- **Package ID:** `ai.graftrobotics.graftassist`
- **App Name (12 / 20 chars max, no "Even"):** `Graft Assist`
- **Version:** `0.1.0`
- **Tagline (47 / 50 chars max):** `HearAura + Graft Robotics G2 HUD & Practice L0`
- **Icon:** `assets/icon-24x24.png` (24x24 RGBA PNG, opaque `#F4F4F4` raster-aligned 2x2 blocks on transparent background)
- **Privacy Policy URL:** `https://hearaura.app/privacy` (and `https://graftrobotics.ai/privacy/`)
- **Support / Source URL:** `https://github.com/craigm26/robot-gate`

### Store Description (under 2000 chars)

```text
Graft Assist brings HearAura and Graft Robotics to Even Realities G2 smart glasses as a calm, monochrome heads-up display.

Works right away with zero hardware:
- Offline Practice Cell (L0_OBSERVE): walk through Envelope 0.2 pre-flight motion checks (ALLOW, keep-out DENY, and zero-pixel MicroDuck thermal alerts) directly on your lenses.
- HearAura Companion: high-contrast hard-of-hearing quick cards on your phone mirrored onto your glasses, plus setup steps for HearAura's native on-device notification captions and an optional local-LAN caption feed.

Connects to your own local robot-gate (optional):
- Read-only cell status, trust tier, declared stop means, activity state, and zero-pixel thermal summaries from your local robot-gate bridge.
- One-action Software HOLD (0 PL/SIL) from the G2 contextual menu, sustained press, or phone bar.

Safety and privacy boundary:
- Software checks, HUD readouts, and Software HOLD carry 0 PL/SIL credit. They are not an emergency stop and never replace a hardwired ISO 13850 E-stop or hardware safety controller.
- This glasses plugin never arms, promotes, approves, or executes live robot moves. Live robot approvals stay on the HearAura iOS app signed card (hold plus Face ID).
- Zero cloud speech recognition, zero analytics, zero accounts, and zero raw camera pixels crossing the decision boundary.
```

## Reviewer QA Notes (for Portal Review Form)

- **No hardware required:** Opens directly into the offline **Practice Cell (L0_OBSERVE)** with 4 interactive checks (never a black screen).
- **Gestures:** Tap or scroll to cycle scenarios/cards; open the G2 contextual menu to switch views or trigger Software HOLD (0 PL/SIL); long-press triggers Software HOLD (0 PL/SIL); double-tap on the main screen invokes `shutDownPageContainer(1)` to open the native exit dialog.
- **Network permission:** Used only when the user enters their own local `robot-gate` URL or local LAN caption JSON URL on the phone screen and taps Save. No external cloud services are contacted.
- **Background behavior:** Uses lightweight state updates and remembers saved URLs and active mode across launches via `setLocalStorage`.

## Exact Publish Commands (Run by Craig on Local Terminal)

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
  --tagline "HearAura + Graft Robotics G2 HUD & Practice L0" \
  --description-file store-description.txt \
  --icon assets/icon-24x24.png

# 6. Promote to Beta and test on physical G2 before clicking Submit in hub.evenrealities.com
npx evenhub promote 0.1.0 --to beta
```
