# Graft Assist for Even Realities G2

What one robot cell is doing, on the G2 glasses and on the phone: one status, one reason, one next step, and HOLD.

> **Software only (0 PL/SIL).** Nothing in this app replaces guarding or the robot's own stop. HOLD stops the next move. It does not cut the arm's power. Microduck has no E-stop: to cut its power, hold Select on its gamepad.

## What works today

- The lens page, the phone page and the practice cell work in the tests of this folder.
- **Connecting the packed app to a gate is not tested on a phone yet.** This needs a robot-gate newer than 0.14.0. Start the gate with `--watch-origin` and the address shown under "How to set up the gate" in the app. The gate then lets this app read the status and send HOLD, nothing else. Two things can still stop it: the phone may refuse an `http://` gate, and the app may have no web address (it then shows `null`), which the gate never accepts. Without the setting, the status stays at "No answer". A HOLD can still reach the gate, but the app cannot read the answer, so it says HOLD FAILED.
- This version was not tried on real glasses. Line lengths are measured with the font of Even's simulator 0.9.5.

## The glasses

| Page | What it shows |
| --- | --- |
| Cell | The status, the stop to use now if there is one, the reason, the next step, the trust level and the time of the reading |
| Details | Who pressed HOLD and when, what HOLD does, the robot's stop, the live check, the gate version |
| Lab pages | Voice phrases, fleet, Microduck heat view and drive, arm checks, HearAura cards. Off until the switch on the phone page is on |

- **Long press** (ring, left or right temple): HOLD, on every page. It does nothing else.
- **One tap:** Cell to Details and back. **Scroll:** the next Details page. **Two taps:** back, or the exit question on the Cell page.
- **Menu:** HOLD, Cell, Details, and Lab pages when they are on.

Cell and Details send only `GET /v1/ready`, every 2 seconds, and HOLD. HOLD is `POST /v1/hold`, without the token.

HOLD FAILED stays on every page, also after a restart, until a reading shows that a HOLD is on.

## The code

| File | What it does |
| --- | --- |
| `src/cell.ts` | Reads the gate, sends HOLD, remembers a failed HOLD |
| `src/lens.ts`, `src/lens-font.ts` | The words of Cell and Details, and what fits |
| `src/hud-layout.ts` | All pages, as containers of the SDK |
| `src/lens-sender.ts` | Sends a page only when it changed, and notices a refusal |
| `src/phone.ts`, `index.html` | The phone page |
| `src/gate-client.ts` | Requests of the lab pages |
| `src/safety.ts` | The routes the app may call, and what a move needs |

The status rules are shared with the other pages of this repository: `../scripts/glance.mjs` and `../ui/glance-card.js`. They are loaded as they are, not copied.

## Work on it

```bash
cd even-hub
npm install
npm test
npm run dev
npm run sim
npm run pack
```

`tests/fixtures/gate-replies.json` holds replies of a real gate program with test keys and no robot. `tests/fixtures/record_gate_replies.py` records them again.

Store text and upload: [STORE_LISTING.md](STORE_LISTING.md).
