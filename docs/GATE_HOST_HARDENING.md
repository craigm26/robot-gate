# Gate host hardening

robot-gate decides real moves with a signed RCAN AUTHORIZE from an approver key on a
person's phone (see [HITL_APPROVALS.md](HITL_APPROVALS.md)). That only holds if the
agents that run beside the gate cannot become an approver themselves. This page is
the operating-system half of that: run robot-gate as its own user, keep its secrets
readable only by that user, and serve TLS on the network.

Everything here is software and host configuration with no safety rating (0 PL/SIL).
None of it replaces the hardwired ISO 13850 emergency stop within reach of the cell.

## What an agent must never be able to read or write

| File | Why |
|---|---|
| Cell signing key (`.robot-gate/keys/robot_gate.key.json`, or `private_key_path` in `gate.yaml`) | Re-signs ROBOT.md, so whoever holds it can pin their own approver. Also signs PENDING_AUTH cards and the full-auto lease. |
| Clear token (`$XDG_RUNTIME_DIR/graft-clear.token`, or `/tmp/graft-clear-<uid>.token`) | Clears a HOLD, starts pairing and confirms approver enrollment at the console. |
| `ROBOT.md`, `envelope.json` | The pinned approver list and the signed bounds. |
| `.robot-gate/device_bearers.json` | Device bearer hashes (transport only, but revocation lives here). |
| `.robot-gate/tls/robot-gate-tls.key` | The TLS key the phone pins. |
| `.robot-gate/gate_decisions.jsonl`, `.robot-gate/audit_log.jsonl`, `.robot-gate/trust_ladder.json`, `.robot-gate/autonomy_lease.json` | The records and the trust state. Hash-chained, but whoever owns them can rewrite them. |
| robot-md approver key files (`*.approver.json`) | A backup approver key kept on a laptop belongs in a drawer, not on the gate host. |

The PreToolUse hook (`scripts/safety-gate.mjs`) refuses Read, Edit and shell access
to these names for Claude Code and Antigravity sessions. That is defense in depth
only: Gemini CLI and other hosts may not run the hook, and `python -c` gets around
any hook. The user boundary below is the control.

## One-time setup (Linux)

Run these yourself as an administrator. robot-gate never runs them.

```bash
# 1. A system user and group for the gate, with no login shell.
sudo useradd --system --home-dir /opt/robot-gate --shell /usr/sbin/nologin robot-gate

# 2. The cell directory, owned by that user.
sudo mkdir -p /opt/robot-gate/cell
sudo cp -a ./my-cell/. /opt/robot-gate/cell/
sudo chown -R robot-gate:robot-gate /opt/robot-gate
sudo chmod 700 /opt/robot-gate/cell /opt/robot-gate/cell/.robot-gate
sudo find /opt/robot-gate/cell/.robot-gate -type f -name '*.key*' -exec chmod 600 {} +

# 3. Only the gate's user talks to the servo bus. Remove your own login user and any
#    agent user from the serial group (often dialout), and add robot-gate.
sudo usermod -aG dialout robot-gate
sudo gpasswd -d "$USER" dialout   # log out and in again afterwards

# 4. Network secrets for a LAN bind (GRAFT_API_TOKEN is required off loopback; see
#    "Network bind" below).
sudo install -d -m 700 -o root -g root /etc/robot-gate
sudo install -m 600 -o root -g root /dev/null /etc/robot-gate/robot-gate.env
sudoedit /etc/robot-gate/robot-gate.env    # GRAFT_API_TOKEN=<long random value>

# 5. The unit file from this repository.
sudo cp robot-gate/systemd/robot-gate-hardened.service /etc/systemd/system/robot-gate.service
sudo systemctl daemon-reload
sudo systemctl enable --now robot-gate
```

`robot-gate serve` refuses to start while the cell signing key, the TLS key, the
bearer store or the clear token file is readable by its group or by others, and
prints which file and the `chmod` that fixes it.

The folders matter too: a 0600 key in a folder others can write can be replaced.
robot-gate creates `.robot-gate/keys`, `.robot-gate/tls` and `.robot-gate/memory`
owner-only (0700). When one of them, or the folder of a key kept elsewhere, is open
to group or others, or `.robot-gate` itself is writable by them, `serve` prints one
warning line per folder with the exact command (`chmod 700 <folder>` or
`chmod go-w <folder>`) and still starts. A later release will refuse to start
instead.

## Servo port

A gate drives one servo bus, on one port chosen when it starts: `serial_port` in
`gate.yaml`, then the `BOB_SERIAL_PORT` environment variable, then the only device
in `/dev/serial/by-id` when there is exactly one, then `/dev/ttyACM0`. When a
`/dev/serial/by-id` name points at the same device, the gate uses that name, since a
`ttyACM` number can change after a replug. A request that names any other port is
refused with `PORT_NOT_CONFIGURED`. Reading the servos (`GET /v1/servos/read`) never
changes the hardware baseline; saving one is `POST /v1/snapshot` with `{"live": true}`.

## Network bind

The gate decides who is calling from the address of each connection, never from a
forwarded header (`serve` runs uvicorn with proxy headers off).

- A caller on the gate host itself (a loopback address) is treated the same on every
  bind: reads are open, and changes need `GRAFT_API_TOKEN` when one is configured.
- On a network bind, a caller from another machine needs a credential for every
  request, reads included: `Authorization: Bearer <GRAFT_API_TOKEN>`, or a device
  bearer whose scopes cover the route. Only `POST /v1/hold`, `POST /v1/estop`,
  `POST /v1/pair/complete` and `GET /v1/health` are open. The `/api/` routes follow
  the same rule as `/v1/`. A browser on another machine can therefore not load the
  console page without a token.
- `/v1/release`, `/v1/estop/clear`, `/v1/interop/peers`, `/v1/pair/begin`,
  `/v1/pair/revoke`, `/v1/approvers/enroll` and `/v1/console/tls` answer only a
  caller on the gate host, with the clear token. Clearing a HOLD is done at the cell.

## TLS

`robot-gate serve --tls` makes a self-signed P-256 certificate on first run in
`.robot-gate/tls/` (key mode 0600) and prints its SHA-256 fingerprint to the
service's own output (the journal) only. The cell console shows it again after the
clear token is entered, and the pairing QR carries it, so the phone pins it from a
screen at the cell rather than from the network. Add host names or addresses with
`--tls-san cell.local --tls-san 192.168.1.40`.

Without TLS a bearer sent over the LAN can be read on the wire. That cannot move the
arm, because a move needs the AUTHORIZE, but it can propose, dry-run and spam holds.
The HearAura cockpit refuses to pair with a non-loopback gate that has no TLS.

## Pairing, enrollment and device bearers

1. At the console, enter the clear token and press **Show Pairing QR**
   (`POST /v1/pair/begin`, a caller on the gate host and the clear token only). The QR holds the gate URL,
   the TLS pin, the RURI, the cell key, a one-time code (120 s, one use) and an Auth
   QR session id.
2. The phone scans it, makes its approver key behind Face ID, and sends the code and
   its `rcan-hitl-approver-enrollment/0.1` payload (`POST /v1/pair/complete`). It gets
   its own bearer, shown once. The gate stores only the bearer's SHA-256.
3. The console shows the enrollment fingerprint. Compare every group with the phone.
   If they match, press **Fingerprints match: enroll** (`POST /v1/approvers/enroll`,
   clear token, `tier: commission`). The gate pins the key in
   `safety.hitl_approvers`, re-signs ROBOT.md with the cell key and drops the cell to
   L0, disarmed.

Bearer scopes by device kind:

| Kind | Scopes |
|---|---|
| phone | read, propose, authorize, heartbeat, hold |
| glasses, watch | read, hold |
| agent | read, propose, hold |

A bearer is transport authentication, not human authority: `authorize` only lets the
phone submit a signed AUTHORIZE, which the gate then checks. No bearer may call
`/v1/release`, `/v1/estop/clear`, `/v1/pair/begin`, `/v1/pair/revoke` or
`/v1/approvers/enroll`. Revoke a lost device at the console (`POST /v1/pair/revoke`).

## Stops

`POST /v1/hold` and `POST /v1/estop` need no bearer at all. They are rate-limited per
source address (5 per 10 s), but a stop that would change the latch is always
honoured, and an over-limit stop still reports the latch as held. A stop is never
refused. The browser CSRF check does not apply to them, and the body is read leniently: a
cross-origin, `sendBeacon`, `text/plain`, empty or malformed stop still latches, with a default
reason. The worst a forged stop can do is stop the robot.

## Remaining holes

- An agent with root or passwordless sudo on the gate host defeats all of this. Do
  not give agent sessions passwordless sudo on the gate host.
- Approver changes after the first enrollment still need only the console clear
  token. An `approvers.set` AUTHORIZE from an existing approver is planned.
- The Auth QR session id is issued by pairing but not yet checked when an E-stop
  attestation or a promotion names one.
