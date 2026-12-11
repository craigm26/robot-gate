// The live bridge forwards a signed RCAN AUTHORIZE (and a frozen skill hash) to
// robot-gate unchanged, and never makes one. Runs against an in-process mock
// HTTP server on an ephemeral loopback port; nothing talks to a real gate.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { createLiveBridge } from "../live-bridge.mjs";

function mockGate() {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      seen.push({ path: req.url, body: body ? JSON.parse(body) : null });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ decision: "DENY", allowed: false, code: "HITL_AUTHORIZATION_INVALID" }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, seen, port: server.address().port })));
}

test("moveBob and commandGripper forward authorization and skill_hash unchanged", async () => {
  const { server, seen, port } = await mockGate();
  try {
    const bridge = createLiveBridge({ cellUrl: `http://127.0.0.1:${port}` });
    const authorization = { message_type: 45, message_id: "m-1", thought_id: "invoke-sha256:abc", decision: "APPROVE" };
    await bridge.moveBob({ pose: "ready", live_hardware: true, authorization, skill_hash: "sha256:ff" });
    await bridge.commandGripper({ action: "close", live_hardware: true, authorization, skill_hash: "sha256:ff" });
    await bridge.moveBob({ pose: "home", live_hardware: true });
    assert.equal(seen[0].path, "/v1/bob/move");
    assert.deepEqual(seen[0].body.authorization, authorization);
    assert.equal(seen[0].body.skill_hash, "sha256:ff");
    assert.equal(seen[1].path, "/v1/gripper/command");
    assert.deepEqual(seen[1].body.authorization, authorization);
    assert.equal("authorization" in seen[2].body, false);
  } finally {
    server.close();
  }
});
