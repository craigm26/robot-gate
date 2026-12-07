// Write graft-verify/tests/data/pq/manifest/js_v3.ROBOT.md (+ js_hybrid.pub.json): a ROBOT.md
// signed by the plugin's JS signer with the v=3 footer robot-md and robot-md-gateway define.
// Python (robot-gate and robot-md-gateway) verify it in robot-gate/tests/test_pq_hybrid.py.
// Throwaway test key. Run: node scripts/tests/make-js-manifest-fixture.mjs

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { signRobotMdContent } from "../cell-scaffolder.mjs";
import { generateHybridKeypair } from "../pqsig.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.resolve(HERE, "..", "..", "graft-verify", "tests", "data", "pq", "manifest");
const BODY = fs.readFileSync(path.join(OUT, "robot_md_v3.ROBOT.md"), "utf8").split("\n<!-- ROBOT-MD-SIG")[0];

const kp = generateHybridKeypair();
fs.writeFileSync(path.join(OUT, "js_v3.ROBOT.md"), signRobotMdContent(`${BODY}\n`, kp.privateKeyJson, "js-test-1"));
fs.writeFileSync(path.join(OUT, "js_hybrid.pub.json"), `${JSON.stringify(JSON.parse(kp.publicKeyJson), null, 2)}\n`);
