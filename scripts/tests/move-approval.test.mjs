// A move on a real cell: the gate checks it, a card waits on the phone, and "moved" is said only
// when the gate's own record says so. The replies are recorded from a real gate; only times move.

import assert from "node:assert/strict";
import { test } from "node:test";

import { cardOut, recorded, withArmedCell } from "./gate-mock.mjs";

const POINT = [0.2776, 0.0, 0.1393];

test("a move is proposed, asked for, approved on the phone, and only then said to have moved", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { target_m: POINT, velocity_mps: 0.1 });
    assert.equal(p.sc.verdict, "ALLOW", p.text);
    assert.match(p.text, /^\[!\] AMBER/, "the glance comes first");
    assert.match(p.text, /The gate checks the move again/);
    assert.equal(gate.sent("POST /v1/plan/dry-run").length, 0, "a proposal draws no card");

    cardOut(gate);
    const plan = { planHash: p.sc.planHash };
    const asked = await w.call("execute_verified_motion", plan);
    assert.equal(asked.isError, false, asked.text);
    assert.match(asked.text, /^A move is waiting for your OK\. On the phone: read the card, hold it, then Face ID\. The card lasts 30 seconds\./);
    assert.doesNotMatch(asked.text, /denied|DENY|moved\b/i);
    assert.equal(asked.sc.approval.state, "waiting");
    assert.equal(asked.sc.verdict, "WAITING");
    assert.equal(asked.sc.executed, false);
    const sent = gate.sent("POST /v1/plan/dry-run")[0].body;
    assert.equal(sent.kind, "bob.move");
    assert.deepEqual(sent.args.xyz_m, POINT);
    assert.equal(gate.sent("POST /v1/bob/move").length, 0);

    const still = await w.call("execute_verified_motion", plan);
    assert.equal(still.sc.approval.state, "waiting");
    assert.equal(gate.sent("POST /v1/plan/dry-run").length, 1, "asking for the result draws no second card");

    // Approved on the phone: the gate runs the move and records it.
    gate.on["GET /v1/pending"] = recorded("pending_moved");
    gate.on["GET /v1/bob/status"] = recorded("bob_status_moved");
    const moved = await w.call("execute_verified_motion", plan);
    assert.equal(moved.isError, false, moved.text);
    assert.match(moved.text, /^The robot moved\. Arrival was not measured\./);
    assert.equal(moved.sc.approval.state, "moved");
    assert.equal(moved.sc.executed, true);
    assert.equal(moved.sc.executedOnHardware, true);

    // This server never approves, and never says that a person confirmed anything.
    for (const r of gate.seen.filter((x) => x.body)) {
      assert.equal(/authorization|confirm_hardware_estop|human_confirmed/.test(JSON.stringify(r.body)), false, r.key);
    }
  });
});

test("refused on the phone, and run out: nothing moved, and it says which", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { pose: "home" });
    cardOut(gate, "dry_run_card_2");
    await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    assert.deepEqual(gate.sent("POST /v1/plan/dry-run")[0].body.args.pose, "home");
    gate.on["GET /v1/pending"] = recorded("pending_moved");
    gate.on["GET /v1/audit/receipts"] = recorded("receipts_refused");
    const refused = await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    assert.equal(refused.sc.approval.state, "refused_on_phone");
    assert.equal(refused.isError, true);
    assert.match(refused.text, /^Refused on the phone\. This move was not made\./);
    assert.equal(refused.sc.executed, false);

    gate.on["GET /v1/audit/receipts"] = { status: 200, body: { receipts: [] } };
    cardOut(gate, "dry_run_card", 5);
    await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    gate.on["GET /v1/pending"] = recorded("pending_moved");
    const gone = await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    assert.equal(gone.sc.approval.state, "expired");
    assert.match(gone.text, /Nobody approved the card in 30 seconds/);
  });
});

test("the gate's own refusal is passed on in its words", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { target_m: POINT, velocity_mps: 0.1 });
    gate.on["POST /v1/plan/dry-run"] = recorded("dry_run_unreachable");
    const r = await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    assert.equal(r.isError, true);
    assert.equal(r.sc.approval.state, "refused_by_gate");
    assert.match(r.text, /^The gate refused this move: IK_UNREACHABLE: Bob cannot reach/);
  });
});

test("two waypoints are two cards, one after the other", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { steps: [{ label: "one", target_m: POINT, velocity_mps: 0.1 }, { label: "two", target_m: [0.26, 0.02, 0.15], velocity_mps: 0.1 }] });
    assert.equal(p.sc.verdict, "ALLOW", p.text);
    cardOut(gate);
    const first = await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    assert.match(first.text, /^Move 1 of 2 \(one\): A move is waiting/);
    gate.on["GET /v1/bob/status"] = recorded("bob_status_moved");
    gate.on["GET /v1/pending"] = recorded("pending_moved");
    const second = await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    assert.equal(second.sc.approval.state, "waiting");
    assert.equal(second.sc.executed, false);
    assert.match(second.text, /^The robot made move 1\. Move 2 of 2 \(two\): A move is waiting/);
    assert.deepEqual(gate.sent("POST /v1/plan/dry-run")[1].body.args.xyz_m, [0.26, 0.02, 0.15]);
  });
});

test("HOLD, locked motors, L0, and another card come before a new card", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { target_m: POINT, velocity_mps: 0.1 });
    for (const [ready, state, words] of [
      ["ready_hold", "hold", /^The gate refuses this move\. HOLD is on\. At the robot, with the red E-stop within reach, a person runs: robot-gate hold release --dir /],
      ["ready_disarmed_l1", "locked", /^The gate takes no moves now: L1 · ATOMIC ASSIST: motors locked\. Next, /],
      ["ready_l0", "locked", /^The gate takes no moves now: L0 · OBSERVE: motors locked/],
      ["ready_card_waiting", "busy", /^Another card is waiting on the phone/],
    ]) {
      gate.on["GET /v1/ready"] = recorded(ready);
      const r = await w.call("execute_verified_motion", { planHash: p.sc.planHash });
      assert.equal(r.sc.approval.state, state, r.text);
      assert.equal(r.isError, true);
      assert.match(r.text, words);
    }
    assert.equal(gate.sent("POST /v1/plan/dry-run").length, 0);
    gate.on["GET /v1/ready"] = recorded("ready_hold");
    const q = await w.call("propose_motion", { target_m: POINT, velocity_mps: 0.1 });
    assert.equal(q.sc.verdict, "DENY");
    assert.match(q.text, /robot-gate hold release --dir/);
    assert.doesNotMatch(q.text, /ALLOW/);
  });
});

test("no answer from the gate of a real cell: nothing is allowed, nothing moves, never a simulation", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { target_m: POINT, velocity_mps: 0.1 });
    await gate.stop();
    gate.stop = async () => {};
    const q = await w.call("propose_motion", { target_m: POINT, velocity_mps: 0.1 });
    assert.equal(q.sc.verdict, "NO_ANSWER");
    assert.equal(q.sc.approved, false);
    assert.doesNotMatch(q.text, /ALLOW|SIMULATION|Sim\b/);
    const r = await w.call("execute_verified_motion", { planHash: p.sc.planHash, humanConfirmed: true, estopVerified: true });
    assert.equal(r.isError, true);
    assert.match(r.text, /^No answer from the gate\. Nothing moved\./);
    assert.equal(r.sc.executed, false);
    assert.equal(r.sc.mode, "no_answer");
  });
});

test("a gate-made cell is checked against its own signed limits", async () => {
  await withArmedCell(async (w) => {
    const st = await w.call("get_cell_status");
    assert.equal(st.sc.preset, "so-arm101");
    assert.deepEqual(st.sc.envelope.workspace, { min_m: [-0.2, -0.34, 0], max_m: [0.34, 0.34, 0.25] });
    const denied = await w.call("propose_motion", { target_m: [0.0, -0.12, 0.31], velocity_mps: 0.1 });
    const allowed = await w.call("propose_motion", { target_m: [0.3, 0.0, 0.2], velocity_mps: 0.1 });
    assert.deepEqual([denied.sc.verdict, allowed.sc.verdict], ["DENY", "ALLOW"], `${denied.text}\n${allowed.text}`);
  });
});

test("the arm moved but stopped short: never 'moved', and never 'did not move'", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { target_m: POINT, velocity_mps: 0.1 });
    cardOut(gate);
    await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    gate.on["GET /v1/pending"] = recorded("pending_moved");
    // The recorded move had no arrival measurement. These two fields are the gate's own names for one that missed.
    const missed = structuredClone(recorded("bob_status_moved"));
    Object.assign(missed.body.last_move, { arrived: false, arrival_plain: "The arm stopped short." });
    gate.on["GET /v1/bob/status"] = missed;
    const r = await w.call("execute_verified_motion", { planHash: p.sc.planHash });
    assert.equal(r.isError, true);
    assert.equal(r.sc.approval.state, "not_confirmed");
    assert.equal(r.sc.verdict, "NOT_CONFIRMED");
    assert.equal(r.sc.executed, false);
    assert.equal(r.sc.executedOnHardware, true);
    assert.match(r.text, /^The robot moved, but it did not arrive\. The arm stopped short\./);
  });
});
