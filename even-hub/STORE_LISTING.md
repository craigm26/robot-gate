# Even Hub store listing (Graft Assist v0.3.0)

Text and commands for [hub.evenrealities.com](https://hub.evenrealities.com/). A person does the upload.

> 0.3.0 was uploaded and submitted for review on 2026-12-22. It replaced 0.2.0, whose review was cancelled. Raise the version before the next upload.
>
> Screenshots: 576 x 288 RGBA captures from the latest simulator (`--automation-port`, then `GET /api/screenshot/glasses`). The review refuses black backgrounds.

## Fields

- **Package ID:** `ai.graftrobotics.graftassist`
- **App name:** `Graft Assist`
- **Version:** `0.3.0`
- **Tagline (at most 50 characters):** `See your robot cell's state. Long press for HOLD.`
- **Icon:** `assets/icon-24x24.png`
- **Privacy policy:** `https://graftrobotics.ai/privacy`
- **Support and source:** `https://github.com/craigm26/robot-gate`
- **Description:** `store-description.txt` (at most 2000 characters)

## Notes for the reviewer

- **No robot needed.** Without a gate address the app shows a practice cell, marked PRACTICE on every page.
- **Controls.** A long press on the ring or a temple is HOLD, on every page. One tap opens Details, and a scroll moves on. Two taps go back. Two taps on the first page open the system's exit question.
- **Lab pages.** They are off. The switch "Lab pages" on the phone page shows them, and adds "Lab pages" to the menu.
- **Permissions.**
  - `network`: the gate address and the caption address that the person saves. No other address.
  - `g2-microphone` and `phone-microphone`: the Voice lab page. It shows how loud the microphone is. The sound is not kept and not sent.
  - The Listen button on that page uses the phone's own speech service, where there is one. That service may send sound to its maker.
- **Moves.** The first pages send only HOLD. A move from a lab page needs two switches, a check by the gate, and a button on the phone held for one second, or a nod with its switch on.
- **HOLD.** Software only (0 PL/SIL). This app cannot release a HOLD.

## Commands

```bash
cd even-hub
npm test
npm run pack
npx evenhub upload release/graft-assist.ehpk -m "Cell page first, one HOLD on every page, lab pages behind a switch"
```
