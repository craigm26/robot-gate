# Human approvals (RCAN AUTHORIZE) in robot-gate

robot-gate lets an agent do almost everything on its own: read the cell, scaffold
it, propose moves, dry-run them, and hold the robot. Three things need a person's
signed decision, checked inside robot-gate before anything happens:

- a real move (anything that writes the servo bus),
- arming the motors,
- a trust promotion.

Simulation is unchanged. Moves with `live_hardware: false`, simulated gripper
commands, dry runs and intent plans run while the gate is in `sim` mode need no
approval.

A software HOLD (`POST /v1/hold`, `POST /v1/estop`) never needs any approval.

Every check described here is software with no safety rating (0 PL/SIL). None of
it replaces the hardwired ISO 13850 emergency stop within reach of the person.

## Formats

Nothing here is a new robot-gate format. The messages are RCAN's:

| Element | Standard |
|---|---|
| Held action | RCAN PENDING_AUTH (message type 10). `original_command` is a COMMAND (type 1) whose `action` is the tool name and whose `parameters.tool_args` are what the approval binds. `requires_auth_from_role` is 3. |
| Approval | RCAN AUTHORIZE (message type 45), no extra members. |
| Binding | `thought_id = "invoke-sha256:" + SHA-256(JCS({msg_id, ruri, scope, tool_name, tool_args}))`, the robot-md-gateway rule, shared through `rcan.hitl` (rcan-py 3.11). |
| Signatures | RCAN message-signing v1 (ML-DSA-65 + Ed25519). The gate signs PENDING_AUTH with the cell key; the approver signs AUTHORIZE. |
| Approvers | `safety.hitl_approvers` in the signed ROBOT.md (`principal_id`, `ed25519_pub`, `pq_pub_sha256`; optional `purpose`, `key_storage`). Keys carried inside a message are only used after they hash to a pinned entry. |
| E-stop device | `safety.estop.devices[].id` in the signed ROBOT.md (RCAN `hardware_safety.physical_estop` stays a boolean). |

Tool names: `plan.execute` (moves), `trust.promote` (promotion and arming),
`safety.estop_attest` (the E-stop statement). The last two are conventions
proposed to rcan-spec.

## What is bound

For a move, `tool_args` are:

```
{plan_hash, robot_id, trust_tier, robot_md_sha256, envelope_sha256, estop_attest_id}
```

The gate recomputes these from its own state when the move arrives. A demotion,
a bounds change, a re-signed ROBOT.md, a new plan or a voided E-stop attestation
between approval and execution voids the approval.

For a promotion or arm, `tool_args` are:

```
{robot_id, from_tier, to_tier, arm, evidence_audit_hashes, estop_attest_id, auth_qr_session_id}
```

`evidence_audit_hashes` are the audit hashes of the gate-recorded clean runs at the
current tier.

## Accept only if all of these hold

- message type 45 and decision APPROVE;
- `ruri` matches the cell;
- `thought_id` recomputes from the gate's own stored PENDING_AUTH and its current state;
- the pending item is outstanding and not expired (30 s for a move);
- the AUTHORIZE is at most 30 s old for a move, 300 s for promotion or arming, and not
  more than 30 s in the future;
- the signer is pinned in the signed ROBOT.md, whose signature verifies and whose
  envelope has not drifted;
- both signature halves verify;
- the bound E-stop attestation is still valid;
- the AUTHORIZE has not been used before.

Any live call without a valid AUTHORIZE returns a body with `decision: "DENY"`,
`allowed: false` and a `code` such as `HITL_AUTHORIZATION_REQUIRED`, and writes an
audit row. Clients must read `decision` in the body, not only the HTTP status:
move and gripper refusals come back with HTTP 200.

## Single use across restarts

Each accepted approval is written to the audit chain (`event: "hitl.spent"`) before
it is acted on. On start the gate rebuilds its spent set from those rows, so a
restart does not reopen replay. If the rows cannot be read, every approval is
refused until they can.

## Choke point and bus guard

The check runs inside `move_bob`, `command_gripper`, the intent plan executor
(when armed), `arm` and `trust_promote`. `/v1/chat/command` and the autonomy runner
reach the bus only through `move_bob` and `command_gripper`, so they need the same
approval. As a backstop the servo bus write methods are wrapped: they raise unless
an accepted approval is being dispatched on the same thread, whatever bus object is
installed. A test walks every registered route with live flags set, with no
AUTHORIZE, a forged one, and a REJECT, and checks that the mock servo writer is
never reached; a positive control with a valid AUTHORIZE checks that it is.

The old booleans (`confirm_hardware_estop`, `hardware_estop_verified`,
`operator_override_for_bench_test`, `operator_signoff`) never grant live motion,
arming or a live promotion. A promotion without an AUTHORIZE is accepted only as a
`sim_only` bench rehearsal. The rehearsal is a dry verdict: it reports `would_promote_to`,
`evidence_ok` and `tier_changed: false`, never changes the persisted Trust Ladder (which live
caps, arm cards and full-auto offers read), ignores the bench override and sign-off
(`overrides_ignored`), and disarms the motors if they were armed. Only a signed AUTHORIZE
raises a tier.

## Routes

| Route | What it does |
|---|---|
| `POST /v1/plan/dry-run` | Intent plan (`goal`, `steps`), or `{"kind": "bob.move", "args": {...}}`, or `{"kind": "gripper.command", "args": {...}}`. An allowed dry run becomes the cell's one pending item and the response adds `pending_auth`, `canonical_plan_bytes` (base64 of the exact bytes `plan_hash` covers), `plan_hash` and `plan_kind`. A newer proposal replaces the older one. After 3 DENYs in a row from one proposer (preflight refusals or signed REJECTs) its proposals are refused for 60 s with `HITL_PROPOSALS_THROTTLED`. |
| `GET /v1/pending` | The pending item, the E-stop attestation request and state, the cell public key (to pin at pairing), the trust tier and the mode. |
| `POST /v1/pending/reject` | `{authorization}` with decision REJECT, signed by a pinned approver. Drops the pending item. |
| `POST /v1/plan/execute` | `{plan_hash, authorization}` runs the pending item (a move, a gripper command or an intent plan). A full intent plan body still runs in simulation. |
| `POST /v1/bob/move`, `/v1/gripper/command`, `/v1/chat/command` | `live_hardware: true` (or `execute_if_approved`) needs `authorization` for the dry-run of exactly those arguments. |
| `POST /v1/hitl/estop-attest/request` | `{stop_device_id?, auth_qr_session_id}`: the gate asks a person to attest the hardwired E-stop. |
| `POST /v1/hitl/estop-attest` | `{authorization}` signing the statement. Valid for at most 30 minutes, and voided by any hold, demotion, leaving armed mode, or a ROBOT.md change. |
| `POST /v1/trust/request-promotion` | `{arm, to_level?, auth_qr_session_id}`. Holds a `trust.promote` item. `to_level` equal to the current tier with `arm: true` is an arm-only request. L3 is not offered here. |
| `POST /v1/trust/promote` | `{authorization}` for the pending promotion. With `arm: true` in the pending item it also arms. |
| `POST /v1/arm` | `{authorization}` for the pending arm-only item. |
| `GET /v1/autonomy/full-auto` | Full-auto state for the phone, glasses and Watch: `full_auto_on`, `time_left_s`, `heartbeat_age_s`, `heartbeat_timeout_s`, `display_line`, `offered` and `offer_blockers`, `last_end`, and the HOLD route. |
| `POST /v1/autonomy/full-auto/request` | `{lease_minutes?, frozen_skill_hashes?, heartbeat_ed25519_pub, approver_principal_id}`, sent with a paired phone's device bearer (authorize scope); anything else is refused with `FULL_AUTO_DEVICE_REQUIRED`. The heartbeat device id is the bearer's device id; a `device_id` in the body is ignored. A request waiting from another device is not replaced (409 `FULL_AUTO_REQUEST_HELD_BY_ANOTHER_DEVICE`). Holds the `autonomy.lease` card. Refused with `FULL_AUTO_NOT_EARNED` unless the ladder has earned L3. |
| `POST /v1/autonomy/full-auto/activate` | `{authorization}`: the fresh AUTHORIZE for that card. Promotes L2 to L3 and issues the lease. |
| `POST /v1/autonomy/full-auto/heartbeat` | `{heartbeat}`: the phone's signed dead-man heartbeat. |
| `POST /v1/autonomy/full-auto/end` | Turns full auto off and returns the cell to L2. Needs no approval. |
| `POST /v1/pair/begin`, `/v1/pair/complete`, `/v1/approvers/enroll`, `/v1/pair/revoke` | Console pairing and approver enrollment. See [GATE_HOST_HARDENING.md](GATE_HOST_HARDENING.md). |

## The E-stop attestation

The statement the person signs is the text of `rcan.hitl.estop_statement`:
they pressed the red hardwired E-stop named in ROBOT.md, it stopped the robot, they
released it, and it is within their reach; the phone, Watch and glasses can only
send a software hold with no safety rating. It is a signed human statement, not
machine verification of the stop. It replaces the old E-stop booleans for moves,
arming and promotion. It does not replace `physical_estop_verified` on
`/v1/release` and `/v1/estop/clear`, which stay at the console with the clear token
and `tier=commission`.

## Decision records (Bounded Embodiment gate-decision-0.1)

Every decision on an authority-gated action (a live move, arming, a trust promotion, an E-stop
attestation) and every software hold writes, next to the robot-gate audit row, one record in the
Bounded Embodiment `gate-decision-0.1` format (the schema `bounded-embodiment>=0.2.0` ships; no
members added). The records are in `.robot-gate/gate_decisions.jsonl`, form their own chain
(`seq` from 0, `prev`, `hash` = `sha256:` + SHA-256 of the RFC 8785 canonical JSON without
`hash`), and are served at `GET /v1/audit/gate-decisions` and in the EV-03 export
(`GET /v1/audit/export-ev03`, member `gate_decisions`, with the chain check).

| Field | Value |
|---|---|
| `principal` | the approver's `principal_id` (`gate:hold` for a hold, `gate:bus-guard` for a guarded write, `unauthenticated` when nothing verifiable was presented) |
| `authority` | the AUTHORIZE `message_id`; null when no AUTHORIZE was presented |
| `cmd` | the tool name (`plan.execute`, `trust.promote`, `safety.estop_attest`), the pending item, `plan_hash`, `model_id`, proposer and bound `tool_args` |
| `decision` | `allow` when an approval is spent, `reject` for a refusal, `stop` for a hold |
| `applied` | equal to `cmd` for `allow`; null for `reject`; the hold for `stop` |
| `envelope` | SHA-256 of the envelope's canonical JSON with `signature` removed |
| `state_digest` | SHA-256 of tier, mode, hold, ROBOT.md and envelope hashes, pending item and attestation id |

A record with a null `authority` is never `allow` or `clamp`: the writer refuses it, and the
verifier reports it. An allow is spent only once its record is written; if the write fails, the
action is refused (`HITL_DECISION_LOG_FAILED`).

## Clean runs are gate-internal

`POST /v1/trust/record-run` refuses every external post (403,
`TRUST_RECORD_RUN_GATE_INTERNAL`). The gate records clean runs itself:

- at L0_OBSERVE, an allowed dry run (`POST /v1/plan/dry-run`), until the cell has the one run
  L1 needs;
- at L1 and above, a live move, gripper command or intent chain that the gate dispatched under a
  signed approval, with the audit hash of that execute receipt as evidence.

These are the `evidence_audit_hashes` a `trust.promote` approval binds.

## The E-stop attestation in place of the booleans

For live promotion, arming and execution the signed E-stop attestation is what stands in for the
hardwired E-stop check. `confirm_hardware_estop`, `hardware_estop_verified` and
`physical_estop_verified` grant none of these. Promotion and arm records say
`estop_basis: signed_estop_attestation` and carry the `estop_attest_id`; they no longer claim
`hardware_estop_verified`. A `sim_only` rehearsal still takes the operator booleans and says
`estop_basis: operator_boolean_sim_only`; it grants nothing live. `physical_estop_verified` keeps
its meaning on `/v1/release` and `/v1/estop/clear`, which stay at the console with the clear token
and `tier=commission`.

## One Trust Ladder

robot-gate's Trust Ladder is the one authoritative trust store. Its file,
`.robot-gate/trust_ladder.json` (`schema: robot-gate.trust_ladder/1`, `authority: robot-gate`),
keeps every robot's record and mirrors this cell's record at the top level (`level` in Workbench
names, `levelNumber`, `cleanRuns`) for the Workbench, the hooks and the lease verifier to read.

- The Workbench never raises a tier in this file. A promotion goes to robot-gate, which needs a
  signed approval; without a bound gate the Workbench refuses with `TRUST_GATE_AUTHORITATIVE`.
- Anyone may demote. A demotion the Workbench or the standalone autonomy runner writes to the file
  is adopted by the running gate. A raised tier written to the file is ignored and overwritten.
- robot-gate does not offer L3 through approvals, so the Workbench refuses an L3 unlock on a cell
  robot-gate owns. A Workbench-only cell (one robot-gate has never served) keeps its own file
  format and behaviour.

## Full auto (L3) from the phone

Full auto is robot-gate's existing `graft.autonomy_lease/0.1` (lease verification, the
240-minute ceiling, the 30 s dead-man window, ROBOT.md and envelope.json digest binding,
HOLD_WATCHDOG and demotion to L0 on any fault). The phone unlocks it; it is not a second
lease format.

**Offered only when earned.** `POST /v1/autonomy/full-auto/request` is refused unless the
cell is at L2_SUPERVISED_CHAIN with the L2 evidence the Trust Ladder needs (5 gate-recorded
clean runs), a frozen skill is on disk under `skills/*.yaml`, the motors are armed, the
E-stop attestation is current, a signed ROBOT.md and an `envelope.json` exist (a lease is
never bound to an `absent` envelope), no hold is latched and the Watch Space watchdogs are
clear. The AUTHORIZE does not skip the ladder.

**A fresh signature, bound to one lease.** The request holds an RCAN PENDING_AUTH for the
tool `autonomy.lease` (scope `admin`, 30 s). Its bound arguments are:
`robot_id`, `from_tier`, `to_tier`, `robot_md_sha256`, `envelope_sha256`,
`frozen_skill_hashes`, `lease_minutes` (default 60, at most 240), `heartbeat_timeout_s` (30),
`heartbeat_ed25519_pub`, `heartbeat_device_id`, `approver_principal_id`, `estop_attest_id`
and `evidence_audit_hashes`. The gate recomputes them at activation. The AUTHORIZE must be at
most 30 s old, single use, and signed by the named approver, who must be pinned in the signed
ROBOT.md. A move approval, an older lease approval or a reused one cannot activate a lease:
each AUTHORIZE names one pending item.

**Inside the lease.** `POST /v1/bob/move` and `/v1/gripper/command` with `live_hardware: true`
and no `authorization` are allowed only while the lease is active, only with a `skill_hash`
in the lease's frozen set (and still on disk), only when the motion itself is one step of that
skill as the file on disk says now, and only after every other check (envelope, receipt latch,
servo health) has passed. A step is a `pose`, a `joints_deg` target (each joint within 0.5
degrees), an `xyz_m` / `target_xyz_m` or `waypoints` point (within 1 mm), or a gripper position
(`close` is 0 to 10 % open, `open` is 90 to 100 %, a number is within 1 %). A move must name
exactly one target. The skill hash is not enough on its own: a lease never turns an arbitrary
motion into an approved one. The autonomy runner's live steps go through the same
path. Anything outside the lease is refused (`FULL_AUTO_OUTSIDE_LEASE`); the lease never
widens a bound. An envelope refusal at L3 demotes the cell, which ends full auto. Each lease
move writes a gate-decision `allow` whose principal is the approver and whose authority is
the AUTHORIZE that issued the lease. Plans sent to `/v1/plan/execute` still need their own
AUTHORIZE.

**The phone is the dead-man.** While full auto is on, the phone sends a heartbeat in the
shape of robot-md-pendant's `PENDANT_HEARTBEAT`:

```json
{"type": "PENDANT_HEARTBEAT", "schema_version": "1.0", "pendant_id": "<device_id>",
 "timestamp_ms": 0, "operator_present": true, "approve_pressed": false,
 "estop_wire_state": "normal", "battery_pct": 80,
 "lease_id": "<lease id>", "seq": 1, "sig": "<base64 Ed25519>"}
```

`sig` is Ed25519 over the RFC 8785 JCS of every other member, made with a per-lease session
key the phone generates for this lease. Its public half is bound into the signed unlock, and
the Face ID key is not needed for every beat. Three rules keep any other device or agent from
keeping the lease alive:

1. The gate accepts the lease request only from a paired phone's device bearer with the
   authorize scope, and takes the heartbeat device id from that bearer.
2. A phone MUST NOT sign an `autonomy.lease` card unless `tool_args.heartbeat_ed25519_pub` is
   the public key it generated for this lease and `tool_args.heartbeat_device_id` is its own
   device id. `robot_gate.full_auto.lease_card_problems` is the reference check; the tests use
   it as the client vector.
3. The card shows the heartbeat key fingerprint (first 16 hex digits of SHA-256 of the raw
   public key), so the person can compare it with the phone's own. `seq` starts at 1 and must
increase, `timestamp_ms` must be within 10 s of the gate clock, and a beat with any member
outside the profile above (plus the optional `fw_version` string) is refused, as
rcan-spec `schemas/hitl-presence-heartbeat.json` (closed) says.
`lease_id` and `seq` are additions to the pendant shape and the session-key binding is new;
both are proposed to the Robot Registry Foundation alongside robot-md-pendant's signed
heartbeat (PD-1).

**How it ends.** A missed 30 s window ends the lease with HOLD_WATCHDOG, L0 and the motors
disarmed. `operator_present: false` or `estop_wire_state: "tripped"` ends it at once. Any
HOLD (`/v1/hold`, `/v1/estop` from the phone, glasses, Watch or an agent) ends it. Lease
expiry, the bound E-stop attestation no longer being current (it lasts at most 30 minutes, and
ends earlier on a hold, fault, demotion, disarm or manifest change; code
`L3_ESTOP_ATTESTATION_LAPSED`), a ROBOT.md or envelope change, a digest mismatch or any
watchdog fault ends it. So a lease runs at most 30 minutes past its attestation; a longer run
needs a fresh attestation and a new lease. A
gate restart revokes it and drops to L0: restart is never resume. The runner's own
`heartbeat` action does not refresh a full-auto lease. Turning it off with
`/v1/autonomy/full-auto/end` returns the cell to L2. Re-entry after any end needs a new
request and a new Face ID AUTHORIZE, and after a fault the ladder has to be climbed again.

Full auto is 0 PL/SIL and never an E-stop. Every surface labels HOLD "Software HOLD (0
PL/SIL). Use the red E-stop for emergencies."

## Pairing a phone and making it an approver

A person at the robot runs `robot-gate phone pair`. It refuses without a terminal and
inside an AI agent session, and it turns the phone link on if it is off.

1. It draws a pairing QR in the terminal. The QR works once, for 2 minutes. It holds
   the phone link's address, the pin of the certificate the running link presents, the
   cell's key pin, and a secret. The phone derives the one-time code and the match key
   from that secret; the secret itself is never sent over the network.
2. The person points the iPhone Camera at it, taps "Open in HearAura", then "Pair with
   this robot", then confirms with Face ID. A link or a QR never pairs by itself: it only
   fills that sheet. The phone makes its approver key behind Face ID and sends the code
   and its `rcan-hitl-approver-enrollment/0.1` payload through the phone link. The gate
   gives it a device bearer, held as provisional until the match code is typed: through
   the phone link and from other machines, a provisional device can read only
   `GET /v1/ready`.
3. The phone shows a 6-digit match code. It computes the code from its own key, the match
   key it read from the QR, and the pairing id and nonce in its own reply. It never shows
   a number the gate sent, and it never sends the code.
4. The person types those 6 digits at the robot. The gate computes the code from the
   enrollment it holds. When they match, the gate pins the key in
   `safety.hitl_approvers` and re-signs ROBOT.md with the cell key, which drops the cell
   to L0 and disarms it: the live check and the E-stop statement must be done again.
   `robot-gate phone pair` therefore refuses while the robot is armed or in full auto,
   and above L0 it says this and asks before the enroll call. It reads the robot's state
   again right before the enroll call, after the last question and also for a key that is
   already pinned, and sends nothing when the robot is armed, in full auto, or the gate
   does not say. A key that is already pinned changes nothing. Three wrong tries, Ctrl-C
   or the timeout close the window,
   revoke exactly that device, and enroll nothing.

The match code is what ties the key to the person's phone. The phone link sees every
byte between the phone and the gate but never sees the match key, so it cannot make the
phone show the code the gate expects for another key. A device that read the QR and
completed first makes the person's phone fail to pair, so the person has no code to type.
This does not hold against something that both sits in the link and saw the QR.

Pairing lets a device in and approves nothing. Every real move, arming and promotion
still needs the signed card on the phone: hold at least 500 ms, then Face ID, then one
RCAN AUTHORIZE the gate verifies, as described above.

`robot-gate phone remove ID` revokes a device's access. It can still send HOLD. Its
approver key stays in ROBOT.md until you take it out and re-sign.

A phone paired with 0.8.0 keeps its bearer for reads and for HOLD. The gate treats it as
an approver's phone again once it pairs with `robot-gate phone pair` (same key: six
digits, ROBOT.md is not changed).

The console page (its pairing QR, its typed one-time code and its fingerprint compare)
stays as it was in 0.8.0, for apps without match codes. See
[GATE_HOST_HARDENING.md](GATE_HOST_HARDENING.md) for per-device scoped bearers, TLS, the
phone link, the stop routes that need no bearer, and the dedicated `robot-gate` system
user.

Agents must not pair a phone, see the pairing QR or the match code, or handle the clear
token. Where agents run as the gate's own user nothing enforces this: such a process can
read the clear token and enroll a key of its own. The terminal check, the plugin hook and
the match code stop mistakes, not a hostile agent. Only a separate gate user stops that.

## Declaring the E-stop and going live

`robot-gate estop add` (a person at the robot) writes the red E-stop to
`safety.estop.devices` in ROBOT.md and re-signs it with the cell key. Like any ROBOT.md
change, that voids the live check, the E-stop statement and any approval that was bound to
the old ROBOT.md. It refuses while the robot is armed or in full auto, and when ROBOT.md
is not signed or does not verify (signing an unchecked file is the person's own act:
`robot-gate sign`). It signs only the text it verified, refuses when ROBOT.md changed while
the person was typing, and replaces the file in one step under the manifest lock
(`.robot-gate/manifest.lock`). The gate's enrollment, `robot-gate sign`, `init` and the
commands that write a new cell (`packs install`, `onboard`, `handover`, the MCP scaffold)
take the same lock. `robot-gate sign` signs what is there without checking it first: that
is its job. The live check fails on a ROBOT.md whose signature does not verify, whatever
gate.yaml says.

`robot-gate go-live` approves nothing and signs nothing on an approver's behalf. It never
sends a demote or a HOLD, and it never asks for the rest pose while the motors are on: it
points to the phone instead (Drop to L0 and disarm, or press HOLD). At L0
only, with evidence missing, no card waiting and no HOLD latched, it sends one dry run of
a slow point inside the envelope with `expect_tier: L0_OBSERVE`, `expect_no_card: true`
and `draw_card: false`. That records the one clean run L0 needs and puts no card on the
phone. It cannot reject a card: `POST /v1/pending/reject` takes an approver's signed
answer.

## Known limits in this version

- The approver key on the phone is a biometric-gated Keychain item
  (`key_storage: keychain-biometric-current-set`). The gate cannot prove from the
  signature that Face ID happened; it relies on the phone's access control. A
  Secure Enclave user-verification signature is planned for v2.
- `auth_qr_session_id` is recorded and bound. Console pairing now issues Auth QR
  session ids, but an E-stop attestation or promotion that names one does not yet
  check it against the console's session.
- Someone present for the 30-minute attestation could approve moves from elsewhere
  on the network for the rest of that window. A per-move presence check is planned
  for v2.
- The autonomy runner moves live hardware only inside a full-auto lease the approver
  unlocked from the phone (see above). The trust-promotion route still does not offer
  L3; the full-auto unlock is the only way in from approvals.
- Full auto relies on the phone app staying alive to send heartbeats. If iOS suspends
  it, the lease ends after 30 s (fail closed, never open).
- An agent that can run shell commands as the same user that owns the cell signing
  key can enroll its own approver and re-sign. Run robot-gate as its own system user
  and keep agent sessions on the gate host without passwordless sudo.
- `bounded-embodiment` has no verifier for a `gate-decision-0.1` chain. robot-gate checks each
  record against the BE schema and checks the chain itself, with BE's canonical JSON.
- The record file and the trust file can be edited by whoever owns them. Run robot-gate as its own
  system user so agents cannot write them.
