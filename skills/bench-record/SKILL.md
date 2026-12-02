---
name: bench-record
description: Start a live robot bench observation and signed recording session with camera feeds, Workbench telemetry, and optional LAN phone viewing.
---

# Bench Record & Live Observation

Use this skill to start a live bench monitoring or recording session with camera feeds, Workbench visualization, and tamper-evident receipt logging, locally or from a phone on the LAN.

## Workflow

1. **Check Cell Status & Open the Bench Tab**:
   - Call `get_cell_status` and deep-link `open_workbench(tab="bench")` so live camera frames, USB serial ports, servo temperatures/voltages, and hardware probes are immediately visible.
   - Verify the cell contains valid signed `ROBOT.md`, `envelope.json`, and `gate.yaml`, and confirm active trust tier (`L0_OBSERVE` read-only Observe mode for observation/teleop recording, or an explicitly approved tier for verified moves).

2. **Start the Bench Dashboard & Optional Phone Remote Viewing**:
   - For local bench monitoring:
     - `robot-gate bench --open`
     - Fallback if `robot-gate` is not on `PATH`: `uvx --from "robot-gate>=0.5.1" robot-gate bench --open`
   - For LAN bench monitoring + phone oversight (trusted private bench network only, when explicitly requested by the operator):
     1. Start Antigravity remote control on the robot host: `agy remote-control start --name "robot"`
     2. Launch the LAN bench server: `robot-gate bench --open --lan` (or `uvx --from "robot-gate>=0.5.1" robot-gate bench --open --lan`)

3. **Keep Receipts & Audit Trail Verifiable**:
   - Confirm session events and approved motions update `.robot-gate/gate_receipt.json` and append cleanly to `.robot-gate/audit_log.jsonl` with unbroken SHA-256 hash links (viewable in `open_workbench(tab="receipts")`).
   - Keep `software_hold` immediately accessible throughout the session.

4. **Supervision & Safety Reminder**:
   - Keep your summary to 2-4 plain-English lines alongside the Workbench card.
   - Explicitly remind the operator that remote phone control and LAN bench streaming are for human-in-the-loop observation only (**0 PL/SIL** safety credit) and **never** replace direct physical line-of-sight supervision or an immediately reachable **ISO 13850 E-stop**.
