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
| E-stop device | `hardware_safety.physical_estop[].id` in the signed ROBOT.md. |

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
`sim_only` bench rehearsal, and it disarms the motors if they were armed.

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

## The E-stop attestation

The statement the person signs is the text of `rcan.hitl.estop_statement`:
they pressed the red hardwired E-stop named in ROBOT.md, it stopped the robot, they
released it, and it is within their reach; the phone, Watch and glasses can only
send a software hold with no safety rating. It is a signed human statement, not
machine verification of the stop. It replaces the old E-stop booleans for moves,
arming and promotion. It does not replace `physical_estop_verified` on
`/v1/release` and `/v1/estop/clear`, which stay at the console with the clear token
and `tier=commission`.

## Known limits in this version

- The approver key on the phone is a biometric-gated Keychain item
  (`key_storage: keychain-biometric-current-set`). The gate cannot prove from the
  signature that Face ID happened; it relies on the phone's access control. A
  Secure Enclave user-verification signature is planned for v2.
- `auth_qr_session_id` is recorded and bound but not yet checked against a console
  Auth QR session (console pairing is a later step).
- Someone present for the 30-minute attestation could approve moves from elsewhere
  on the network for the rest of that window. A per-move presence check is planned
  for v2.
- The autonomy runner (L3) cannot move live hardware, because no approval covers its
  steps. L3 is not offered through approvals in this version.
- An agent that can run shell commands as the same user that owns the cell signing
  key can enroll its own approver and re-sign. Run robot-gate as its own system user
  and keep agent sessions on the gate host without passwordless sudo.
