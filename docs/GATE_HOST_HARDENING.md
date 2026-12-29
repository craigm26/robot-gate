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

## The gate in its own account, with the phone link (Linux with systemd)

`systemd/gate-own-account.sh` in the robot-gate sources does this for a cell that already runs. Read it
first: it runs as an administrator. Turn the motors off at the power switch before you start.

```bash
sudo bash gate-own-account.sh setup --cell ~/my-cell
bash gate-own-account.sh check          # without sudo: tries the ways around it, changes nothing
sudo bash gate-own-account.sh undo      # puts everything back
```

It makes the account `robot-gate` with its own service manager, installs robot-gate there, moves the
cell's private folder and copies its signed files to `/var/lib/robot-gate/cell`, and gives the servo port
to that account only (other USB devices stay as they are). The gate and the phone link then run as
user units of that account, so `phone pair`, `phone on`, `go-live`, `estop add`, `hold release`, `sign`
and `upgrade` work. Run them as `robot-gate-cell <command>`, which asks for your password.
Programs in your own account still reach the gate at `127.0.0.1`: they can read, propose and HOLD.

The Workbench add-on's LiDAR pairing keeps its files in the cell's private folder, so it does not work
with a cell that is set up this way. HOLD, status, previews and move requests do.

To let glasses or another device on the network reach this gate for a while, stop its service, start it by hand with
the computer's address on the robot's network, and start the service again afterwards:

```bash
gate() { sudo -u robot-gate XDG_RUNTIME_DIR=/run/user/$(id -u robot-gate) systemctl --user "$1" robot-gate.service; }
gate stop
robot-gate-cell serve --host 192.168.1.20 --network-token     # Ctrl-C ends it
gate start
```

The first start makes a token, shows it once, and keeps it in a file only the gate's account can read; type it into
the device. `--network-token new` replaces it. The token reads status, proposes and stops. It cannot release a HOLD,
pair a phone or approve a move. Without `--tls` it can be read on the network, so use a network you trust. While
this gate runs, programs on this computer need the token too for anything but reading and HOLD.
The phone link stops with the service, so HearAura cannot reach the robot until `gate start` brings both back.

What it does not do: it cannot help when `sudo` works without a password, or when your account is in
a group such as `docker` that amounts to being an administrator. A backup of the old cell folder may
still hold the signing key. The phone link runs as the gate's account, so a flaw in the link would
still reach the gate's files.

## By hand, without the phone link (Linux)

Choose first. A gate run as a system service with `--tls`, as below, cannot use
`robot-gate phone pair`, `phone on`, `go-live` or `estop add`: each of them refuses a gate
held by another user, and the phone link refuses a gate served with `--tls`. In that setup
no phone pairs through the phone link (HearAura 1.8.1 pairs only through it); only the
console page's pairing flow for older apps works. For a cell with a phone, use the section above.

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
                                           # GRAFT_CLEAR_TOKEN=<another long random value>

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

The only `/dev/serial/by-id` device is chosen by itself only when it looks like a servo
adapter: its device is a `ttyACM` or `ttyUSB`, its name carries a known USB serial chip
(CH340 or CH343, FTDI, CP210x, PL2303), and no other USB serial device is present without a
by-id name of its own. Two links to one device count as one. Otherwise the gate keeps
`/dev/ttyACM0`, says so when it starts, and lists every by-id device in `GET /v1/ready`
(`live_check.serial_by_id`, `live_check.serial_not_chosen_reason`). Setting `serial_port`
in `gate.yaml` is the sure way: it must be an absolute device path, and anything else (a
number, `true`, a list, a relative path) stops the gate from starting with a plain error.

## Network bind

The gate decides who is calling from the address of each connection, never from a
forwarded header (`serve` runs uvicorn with proxy headers off).

- A caller on the gate host itself (a loopback address) is treated the same on every
  bind: reads are open, and changes need `GRAFT_API_TOKEN` when one is configured.
- Releasing a HOLD, pairing a phone and enrolling an approver work only on the gate host and need
  the clear token, never `GRAFT_API_TOKEN`: agents and glasses hold that one, and only a person at
  the robot releases a HOLD. The gate writes a new clear token to its user's runtime folder at every
  start, and `robot-gate hold release` finds it there. Set `GRAFT_CLEAR_TOKEN` to choose one yourself,
  for example when the gate runs as another user than the person at the robot. It is then in no file:
  type it on the console page. Do not give it to an agent.
- With `--host` set to one network address the gate listens on `127.0.0.1` too, on the same port and
  without TLS, for HearAura's link, `go-live` and `hold release`. If another program has that port on
  `127.0.0.1`, the gate does not start, so that a HOLD never reaches another gate.
- On a network bind, a caller from another machine needs a credential for every
  request, reads included: `Authorization: Bearer <GRAFT_API_TOKEN>`, or a device
  bearer whose scopes cover the route. Only `POST /v1/hold`, `POST /v1/estop`,
  `POST /v1/pair/complete` and `GET /v1/health` are open. The `/api/` routes follow
  the same rule as `/v1/`. A browser on another machine can therefore not load the
  console page without a token.
- To a caller from another machine without a credential, `GET /v1/health` says only
  `ok`, `version` and `estop_latched`. A CORS preflight passes without a credential only
  when it carries an `Origin`.
- Every allow and deny is decided on the path the router matches, never on a path rebuilt
  from the `Host` header. The server extra needs Starlette 1.1 or later.
- An empty `--host` is refused: it would listen on every interface.
- A JSON body with a number that is not finite (`NaN`, `Infinity`, `1e999`) or text with a
  lone surrogate is answered 422 before any route runs. The stop routes are the exception:
  a stop is never refused, and its reason is cleaned instead.
- `/docs`, `/redoc` and `/openapi.json` are not served.
- `POST /api/memory/export` answers only a caller on the gate host. It writes under
  `.robot-gate/memory/exports/` with a name the gate chooses and refuses `out_path`; the
  `robot-gate memory export-dataset --out` command is the way to write elsewhere.
- `/v1/release`, `/v1/estop/clear`, `/v1/interop/peers`, `/v1/pair/begin`,
  `/v1/pair/revoke`, `/v1/approvers/enroll`, `/v1/console/tls` and (0.10.0)
  `/v1/console/servo-survey` answer only a caller on the gate host, with the clear token.
  Clearing a HOLD is done at the cell.
- `GET /v1/console/servo-survey` (0.10.0) reads each servo: present position, load, current
  (register 0x45), voltage, temperature, and the EEPROM angle limits and offset. It sends PING
  and READ packets only; the packet builder refuses every write instruction. It is refused
  (409 `SERVO_SURVEY_BUSY`) while a `bob.sequence` runs, a move is in flight, full auto is on or
  the autonomy runner runs. With no servo port it answers plain values marked `sim`. Each survey
  writes a `servo.survey` audit row.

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

## A web page that may watch (`--watch-origin`)

`robot-gate serve --watch-origin https://page.example` lets one named web page read `/v1/health`,
`/v1/ready` and `/v1/activity` and stop the robot (`/v1/hold`, `/v1/estop`). Every other route answers
a request with that page's `Origin` with 403 `WATCH_ORIGIN_REFUSED`, even with a valid token. None is
named by default. A stop is never refused because of this setting.

- The limit is on the page, not on the token. The page holds the gate's own `GRAFT_API_TOKEN`, and
  whoever copies that token can use it outside a browser with all its rights. Name only a page you trust.
- The gate goes by the `Origin` header, which a browser sets. It does not stop programs. It also does
  not stop a hostile page that has the token and points its own web name at the gate (DNS rebinding):
  the browser then sends no `Origin`, or a different one, and the token works with all its rights.
- A browser on the gate's own computer needs no token to read. The named page, open in such a browser,
  can then read those three replies without one.
- The page gets the replies a paired phone gets: device paths, serial numbers, `/home/` paths and
  loopback URLs are hidden, whatever token it sends.
- `*`, `null`, a path, addresses of this computer, and the gate's own address and port are refused. Give
  a name with other letters in its `xn--` form.
- Without `--tls` the token can be read on the wire.

## Pairing, enrollment and device bearers

A phone pairs with `robot-gate phone pair` at the robot, through the phone link, and
becomes an approver when the person types the match code the phone shows (see
[HITL_APPROVALS.md](HITL_APPROVALS.md)). The console flow below stays for older apps.
A phone paired with 0.8.0 keeps its bearer for reads and for HOLD. The gate treats it as
an approver's phone again once it pairs with `robot-gate phone pair` (same key: six
digits, ROBOT.md is not changed).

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
   `safety.hitl_approvers`, re-signs ROBOT.md with the cell key, and drops the cell to
   L0 and disarms it.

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

## The phone link

The phone link is robot-gate's own HTTPS listener for paired phones on this network
(`robot-gate phone on`, which runs `robot-gate phone serve` as the user unit
`robot-gate-phone.service`). It is a separate process in front of the gate. The gate
itself keeps listening on `127.0.0.1` only.

What it exposes:

- One TLS port (8795 by default) on the LAN address of the default route. Never
  `0.0.0.0` or `::`. By default it does not use an address in the tailnet range
  (100.64.0.0/10) or on an interface whose name marks a VPN, tunnel or container (such as
  `wg`, `tun`, `tailscale` or `docker`). It cannot recognise every VPN by name, so check the
  address `phone on` prints. `--bind ADDRESS` listens where you say. The address phones are
  given must lead to the address it listens on: `phone on`, `phone serve`, `phone pair` and
  `go-live` refuse an address that does not.
  Its own self-signed certificate and key live in its state folder
  (`<cell>/.robot-gate/phone/`, 0700, key 0600). The certificate is reused until
  `phone on --new-certificate` replaces it, and then every phone must pair again.
- An exact list of routes. Everything else is answered 404 by the link and never reaches
  the gate. Each body is checked against an allowlist for its route, and the link writes
  the proposer name itself.
- `POST /v1/hold` and `POST /v1/estop` with no bearer, never refused and never rate
  limited. The link writes the stop's body itself.
- `GET /v1/phone/hello` with no bearer: the schema and whether pairing is open, nothing
  else (no version).
- `POST /v1/pair/complete` only while `robot-gate phone pair` has a pairing window open.
  The window file holds the pairing id, the expiry and the SHA-256 of the one-time code,
  never the code. The window file and the record of what was forwarded are read only as
  regular files of at most 64 KiB, without following a link and without waiting. A wrong
  code is answered by the link itself and never reaches the gate (at most one such answer
  per second per address and 30 per window). The right code is forwarded once, then the
  window closes.
- Every other route needs a paired phone's bearer. A phone whose pairing is not finished
  may only call `GET /v1/ready`.
- The camera frame (`GET /v1/camera/frame.jpg`, exactly `?source=<name>` or no query) for
  the names `wrist`, `oakd` and each `gate.yaml` `cameras` entry, read per request, only
  while `gate.yaml` says `phone_link: camera: true`.

What a paired phone never gets (0.10.0): a device path (also URL-encoded), a by-id or by-path
name (it carries the device's serial number; also without its folder), a serial port name, a
serial number marked as one (`SN0001` in any case, `S/N 123`, `serial: 5A7B0123`, or the value
of a `serial` key), a `/home/` path or a loopback sidecar URL with its port (any 127.0.0.0/8
address, `[::1]:`, the long IPv6 loopback forms, `::ffff:127.0.0.1`, `localhost:`). The gate
hides each such part of every JSON reply to a device bearer, in keys as well as values, GET or POST (the live check's reply and
a move's `HARDWARE_WRITE_ERROR` included), with `(hidden from phones)`, and the phone link
does the same to every JSON reply it passes on, whatever gate answered. A signed document that
had to change (the live check's receipt) reaches the phone without its signature fields and
with `redacted_for_phone: true`; the receipt on disk keeps them. `/v1/ready` sends
`live_check.serial_port: null` with `serial_port_set`, an empty `serial_by_id` and no
`serial_not_chosen_reason`. `X-Camera-Device` is a product label ("Logitech Brio 101",
"OAK-D-Lite", "USB camera"), set by the gate for a device bearer and again by the link, and
the offline placeholder picture prints fixed words. Callers on the robot without a device
bearer (go-live, the console, the chess bridge) get the full replies.

A device bearer also gets only these reply types: JSON, a JPEG or PNG frame, and the MJPEG
camera stream. The compliance pack (a zip holding the signed receipt, gate.yaml and the audit
log) and the HTML console are refused to it before they run, on every bind, and any other
reply type (a zip, a page, text, bytes) after the route answered: 403
`DEVICE_REPLY_TYPE_REFUSED`. An error inside a route reaches it as JSON 500 `GATE_ERROR`,
never as server text, and a reply header that names a device is dropped. The phone link
applies the same list (`device_auth.DEVICE_REPLY_TYPES`) to every reply it passes on. Fetch
the compliance pack at the robot, or with the master token.

What it never forwards: the console routes, the clear token header, any route that
clears a HOLD or an E-stop latch, `/v1/pair/begin`, `/v1/pair/revoke`,
`/v1/approvers/enroll`, `/v1/console/tls`, `/api/` routes, the console page, and any
request with a credential it did not check. It never sends a request anywhere but
`http://127.0.0.1:<port>` (`--gate-port`, default 8785). No option or environment
variable changes that host, and it refuses a gate served with `--tls`. Before it sends
a bearer to that port it checks in `/proc/net/tcp` that the process listening there
belongs to the gate's user. Its `listen.json` names that port (`gate_url`). `phone status`,
`phone pair` and `go-live` say when it is not the gate they were asked about or no gate
answers there: a stop from a phone would not reach the gate. `phone off` checks the motion
of every gate the link can forward to: the one the running link names (its `listen.json` and
its unit), the one named in the folder it was given, and a `--gate-port` it was given other
than the default (the default 8785 only when nothing else names a port).

The bearer file it reads: the gate's own `<cell>/.robot-gate/device_bearers.json`
(token hashes only), or the path given with `--bearers-file`. It keeps no store of its
own. It stats the file on every bearer request and reads it again when its inode, size
or modification time changes, so a phone removed with `robot-gate phone remove` is
refused from its next request. It also asks the gate for its device list
(`GET /v1/pair/devices`) at most once a second and refuses a device the gate does not
list.

### Running the phone link as its own user

By default `phone on` runs the link as the gate's own user. A link that is ever
compromised then holds everything that user can read: the clear token, the cell key,
ROBOT.md. Running it as a separate, walled-off user limits that to the link's own key
and the bearer hashes. `phone on` does not set this up; you do it by hand, as an
administrator.

The link as its own user needs only two things: read access to the gate's bearer file,
and its own state folder. Today the gate rewrites `device_bearers.json` owner-only (0600)
inside an owner-only folder at every pairing and every revoke, so a second user cannot
read it without loosening the gate's own folder. In this release that step is not
available. Until the gate can keep a copy of the bearer hashes that another user may
read, keep the link on the gate's user (what `phone on` does) and keep the rest of this
section for when it is.

The unit below is taken from the system unit of the stopgap phone front. Replace
`/home/robot/cell` with the cell folder, `1000` with the gate user's id, and the LAN in
`IPAddressAllow=` with your network.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin robot-gate-phone
sudo uv venv /opt/robot-gate-phone      # an install owned by root that this user can read
sudo uv pip install --python /opt/robot-gate-phone/bin/python "robot-gate[robot]"
sudo install -m 644 robot-gate-phone.service /etc/systemd/system/robot-gate-phone.service
sudo systemctl daemon-reload && sudo systemctl enable --now robot-gate-phone
```

```ini
[Unit]
Description=robot-gate phone link as its own user (LAN:8795 -> 127.0.0.1:8785)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=robot-gate-phone
Group=robot-gate-phone
ExecStart=/opt/robot-gate-phone/bin/robot-gate phone serve --dir /home/robot/cell --state-dir /var/lib/robot-gate-phone --bearers-file /home/robot/cell/.robot-gate/device_bearers.json --gate-port 8785 --gate-uid 1000 --bind lan --port 8795
Environment=PYTHONUNBUFFERED=1
Restart=on-failure
RestartSec=3
UMask=0077
StateDirectory=robot-gate-phone
StateDirectoryMode=0700
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @debug @cpu-emulation @obsolete
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
IPAddressDeny=any
IPAddressAllow=localhost 192.168.1.0/24

[Install]
WantedBy=multi-user.target
```

Notes on the unit:

- `--gate-uid` names the user the gate runs as, so the link's check of who listens on
  the gate port still works. `PrivateUsers=` and `ProtectProc=invisible` are left out on
  purpose: either one hides the gate's user from that check and the link then refuses
  every bearer.
- With `--state-dir` and `--bearers-file` both given, `phone serve` reads nothing else
  from the cell, so the cell folder itself can stay closed to this user.
- `robot-gate phone pair` writes the pairing window into the link's state folder. With
  the link on its own user, that folder belongs to the link, so `phone pair` cannot open
  a window there either. This is the second reason the setup waits for a later release.

### Agents on the gate host

Agents must not pair a phone, see the pairing QR or the match code, or handle the clear
token. Where agents run as the gate's own user (Bob today) nothing enforces this: such a
process can read the clear token and enroll a key of its own. The terminal check, the
plugin hook and the match code stop mistakes, not a hostile agent. Only a separate gate
user stops that (see "One-time setup" above).

## Stops

`POST /v1/hold` and `POST /v1/estop` need no bearer at all. They are rate-limited per
source address (5 per 10 s), but a stop that would change the latch is always
honoured, and an over-limit stop still reports the latch as held. A stop is never
refused. The browser CSRF check does not apply to them, and the body is read leniently: a
cross-origin, `sendBeacon`, `text/plain`, empty or malformed stop still latches, with a default
reason. The worst a forged stop can do is stop the robot.

The latch is set before the body is read. The rest of the HOLD (watchdog stop, lease revoke,
records) waits at most 1 s for the body, then runs with the default reason. The stop reply,
`/v1/status` (`last_hold`) and `/v1/ready` (`hold`) say whether every step of the last HOLD
worked (`hold_complete`) and whether the watchdog was told (`watchdog_notified`).

If the gate stops in the middle of an audit write (a power cut or a full disk), the log keeps a
line that is not complete. Approvals still work after a restart, and `/v1/status` says so in
`audit_note`. `robot-gate audit repair --dir <cell>` moves such lines to a `.torn.jsonl` file
next to the log and writes an `audit.repair` row; it refuses any other damage and then changes
nothing.

## Remaining holes

- 0.10.0 arm model: the pan direction (`arm_model.BOB_PAN_SIGN`, -1 = + pan turns left, as in
  0.9.1) is not measured. If it is wrong, every point with y not 0 is reached on the mirror
  side, and with an asymmetric keep-out the gate would check the mirror point. Calibration
  stage 2 measures it with one small move before any xyz move off the centre line.
- The IK safe ranges are in the gate's joint frame, but some of them may have been measured with
  a tick-2048 zero (the lift zero is 2230). Until the servo survey's EEPROM numbers and a
  measured move settle it, the ranges stay as in 0.9.1 and are intersected with the joint limits.
- The named poses `home` and `ready` were retuned in 0.10.0 (inside the `so-arm101` preset
  keep-in with 15 mm to spare, keep-in unchanged) and have not yet been run on Bob. Watch the
  first move to each.
- `kinematics.base_to_surface_m` is read by the gate (below-surface check and status), but the
  chess bridge still assumes the board is level with the base.
- A skill freeze needs a person's signed `skill.freeze` approval bound to the skill file's
  digest (0.10.0), but a skill file put under `skills/` by hand (anything that can write the
  cell folder) is still listed, and an L3 lease can name it. Signed frozen skills are planned
  (`graft.frozen_skill/0.2`). The phone link does not yet offer the freeze routes, so the
  approval reaches the gate through the agent or a direct bearer.
- Two other ways still write a skill file without an approval: `robot-gate pack install`
  (`skillpacks.install_skill_pack`) and the library call `intent.freeze_verified_skill`. Both
  need local file access to the cell folder (no gate route or MCP tool reaches either), the
  same hole as a hand-placed file. Signed frozen skills (R7b) close all three.
- The phone scrub hides patterns it knows (device paths, by-id and by-path names, serial
  ports, marked serial numbers, loopback URLs, `/home/` paths), and only in JSON; any other
  reply type is refused to a phone instead. A LAN host name or address in a reply, or a serial
  number with no marker around it and not under a `serial` key, is not hidden; no reply
  carries one today.
- The servo survey reads servos 1 to 6 one at a time under the bus lock; while it runs (about
  0.5 s on a healthy bus, longer with silent servos) a move waits for the bus.

- The Host check that blocks DNS rebinding covers the camera routes only. Other read routes
  still answer a page that reaches the gate under another name.
- A client that reaches the camera by a name other than loopback, the bind address or this
  machine's host name (for example a host alias) now gets 421.
- The jaw wait after a gripper step is a time estimate from the commanded speed, not a reading
  that the jaw stopped moving.
- A phone record narrowed by hand can get the `camera` scope back at its next re-pair.
- A HOLD that lands while a step asks the watchdog can show the watchdog's words in
  `/v1/activity` instead of "HOLD latched". The HOLD itself and the gripper open are unchanged.
- An agent with root or passwordless sudo on the gate host defeats all of this. Do
  not give agent sessions passwordless sudo on the gate host.
- Approver changes after the first enrollment still need only the console clear
  token. An `approvers.set` AUTHORIZE from an existing approver is planned.
- The Auth QR session id is issued by pairing but not yet checked when an E-stop
  attestation or a promotion names one.
- On a large audit log, the EV-03 evidence export and the evidence hash read can still hold the
  gate's runtime lock for seconds, and the rest of a HOLD waits for them (the latch itself does
  not).
- A very large response, such as an export of a large log, can stall the gate's event loop for
  about 0.4 s, and other requests wait that long.
- Refused requests from other machines and stops from new addresses each write an audit
  row; rows are combined per address for a minute, but a caller that uses many addresses
  can still add rows quickly.
- On a network bind, a device bearer with the read scope can call every `GET` route, not
  only the ones the phone needs.
- Every process on the gate host counts as a local caller, so a local program that forwards
  network requests (such as the phone link) makes those requests look local to the gate;
  the console routes still need the clear token, which the phone link never forwards.
- A secret folder that is a symbolic link is reported when the gate starts, but `phone on`,
  `phone pair` and `go-live` do not refuse it yet.
- After a rollback to 0.8.0, pair every phone again: 0.8.0 does not tell a phone that was
  paired but not confirmed from a full one, and it does not read the HOLD file. Stop a pairing
  in progress before a rollback.
- The 0.8.0 console pairing, without a match code, cannot complete behind the phone link.
- A local caller can choose the proposer name a card shows.
- The first HOLD writes its file on the gate's event loop, so on slow storage its reply and
  other requests wait for that write. The latch never waits.
- While the gate writes its device file (a pairing, an enrollment, a removal: about 40 ms,
  longer on slow storage), the rest of a HOLD and its reply wait for the write. The latch does
  not, unless a request that carries a phone's bearer arrives during the write: that request
  waits on the gate's event loop, and every other request waits behind it, HOLDs included.
- If another process of the gate's user holds the device file's lock
  (`.robot-gate/device_bearers.lock`), that wait has no limit: once the gate has a write to make
  (a pairing, a removal, an enrollment that ran out) and a request that carries a phone's bearer
  arrives, the gate answers nothing, HOLDs included, until the process lets go. Only the serving
  gate takes that lock, for the moment of a write. A process that can hold it can also stop the
  gate outright. Use the red E-stop.
- A lower trust tier written to the trust file on disk takes effect at the gate's next action.
  Until then `/v1/ready` can show L0 and armed together. No move runs at the old tier.
- An arm-only card approved at L0 arms the cell at L0. Moves stay simulated, and a live check
  is refused while it is armed.
- `serve --tls` on a port that is taken can leave a new TLS certificate behind while it says
  that nothing was changed.
- A HOLD step that fails on file permissions can show that file's full path in the HOLD reply
  and in `/v1/status` on loopback.
- The trust file is written through one fixed temporary name with no lock, so two writes at the
  same moment in one gate can lose one of them.
- The match code proves which device the person is looking at, not that the device holds the
  private key. A device that presents a pinned key's public half, and whose code the person
  types, reads as that approver's phone and replaces it. It cannot sign. Proof of possession at
  pairing comes in a later release.
- A ROBOT.md that is a symbolic link is replaced by a regular file when it is signed again.
- Two gates run by the same user share one clear token file, in that user's runtime folder. It
  holds the token of the gate that started last, and the other gate's token is then in no file.
  Run one gate per user, or give each gate its own `GRAFT_CLEAR_TOKEN` and type it with
  `--ask-token`.
- After a good re-pair of a key that is already pinned, one `/v1/ready` reply can say
  `provisional: false` and `approver: false` before the next one says `approver: true`. A client
  reads twice before it tells a person the phone is not an approver.
- When the device file cannot be saved during an enrollment (a full disk), the reply says the
  phone is not an approver's phone yet, while the running gate treats it as one until its next
  restart.
- `packs install`, `onboard` and `handover` end with a Python traceback when another command
  holds the manifest lock for more than 10 s. Nothing is written.
- In a cell that has a signing key, an unsigned ROBOT.md whose text quotes a signature footer
  fails the live check.
- `serve` accepts a FIFO in place of its serve lock file. A HOLD file that someone else changed
  between a HOLD's two writes is reported complete: the latch still survives a restart, but the
  reason shown can be wrong.
- The agent's stop tool reads `GRAFT_CELL_URL` as scheme, host and port. A path in it is not
  used. It tries the scheme the URL names first and the other one when the gate refuses that.
- `phone on` with another folder, port, address or `--new-certificate` restarts a running phone
  link without asking whether the robot is armed. Phones lose their HOLD path until the link is
  back, and after a new certificate until they pair again. Disarm first.
- One user has one phone link (`robot-gate-phone.service`). `phone on` for a second cell moves
  the link to that cell.
- A `phone on --new-certificate` that is refused afterwards (for example because the port is
  taken) has already replaced the certificate on disk. The running link keeps presenting the old
  one until its next restart; from then on every phone must pair again.
- When a gate is too busy to answer for the whole 3 s, the agent's stop tool says there was no
  reply and that the gate may or may not have latched. A plain gate still takes that HOLD from
  its queue when it is back. A gate served with `--tls` does not get it in that call: send the
  HOLD again, or press HOLD on a phone or at the console.
- `phone off` reads the gate's port from the link's unit file. A unit file edited by hand (for
  example `--gate-port=N` in one word) can leave that gate out of what it asks.
