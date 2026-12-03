# robot-gate, graft-core and graft-verify

Open-source tools from [Graft Robotics](https://graftrobotics.ai) for robots driven by AI models.

| Folder | What it is | Install |
| --- | --- | --- |
| [`robot-gate/`](robot-gate/) | Pre-flight check for a robot cell. Tests the limits in `ROBOT.md` before motion is allowed, signs a receipt for each check, and builds an evidence pack (cell passport, receipts, hazard list). | `uvx robot-gate bench --open` |
| [`graft-core/`](graft-core/) | Optional Rust version of the path check and a record verifier, used by robot-gate when installed. | `uvx --with graft-core robot-gate ...` |
| [`graft-verify/`](graft-verify/) | Rust checks for cell passports, the public log and RCAN signer key files. | Rust crate |

Setting up an SO-ARM101 from scratch, including optional registration with the Robot Registry Foundation: <https://graftrobotics.ai/start/>.

## Open-Source Stack (Core Specs + Strictly Opt-In Layers)

Graft Robotics builds on an offline-first open-source core (**`bounded-embodiment`** Envelope 0.2 + RFC 8785 JCS + pqc-hybrid-v1 signatures (ML-DSA-65 + Ed25519), **`ROBOT.md/1.1`**, **`graft-core`**, and **`graft-verify`**) with local keys by default and zero forced network calls. Higher-level ecosystem layers (**`robot-md-gateway`**, **`robot-md`**, **`RCAN`**, **`RRF`**, and **`castor-hal`**) are **strictly opt-in** (`enabled: false` by default in `gate.yaml`).

```bash
# Inspect active core specs and opt-in layer status offline
robot-gate stack --dir .

# Optional extras (only install what you explicitly choose)
uv tool install "robot-gate[gateway]"   # robot-md-gateway (:8080)
uv tool install "robot-gate[rcan]"      # RCAN signer key-set support
uv tool install "robot-gate[hal]"       # castor-hal (Serial / CAN / ROS 2)
uv tool install "robot-gate[stack]"     # server + robot-md + rcan bundle
```

See [docs/OPEN_SOURCE_STACK.md](docs/OPEN_SOURCE_STACK.md) for the full two-layer architecture, `gate.yaml` `integrations:` schema, and `robot-gate init` / `robot-gate stack` CLI reference.

## Try it: Graft Bench

```bash
uvx robot-gate bench --open
```

A web page that runs a robot, films it from every camera you connect, and signs one record of what happened. The demo needs no robot: a simulated desk arm makes six planned moves, each one goes through robot-gate's path check before it runs, and the two that leave the workspace or cross a keep-out zone are denied and never run.

![Graft Bench running the demo: four moves allowed, two denied, an iPhone recording](docs/graft-bench.png)

- **Any camera.** Your laptop webcam works on localhost. Add `--lan` and open the link on a phone to film from there too; each device uploads its recording when the run ends. `--camera /dev/video0` records a camera plugged into the machine running the bench.
- **One signed record.** `bench-record.json` lists every move and verdict, every camera recording and every file the run wrote, each with its SHA-256, signed with ML-DSA-65 (FIPS 204) and Ed25519 over RFC 8785 canonical JSON; both must verify. Check it offline with `robot-gate bench --verify <folder>`. Change one byte of a video and the check fails.
- **Your own robot.** `--check` and `--run` wrap your hardware scripts. When your script asks for a typed confirmation, the page shows the question and passes on exactly what the person types; the bench never answers for them. Run it at the robot, with the hardwired stop in reach.

```bash
robot-gate bench --lan --camera /dev/video0 \
  --check "python scripts/my_check.py --read-only --out {out}/check" \
  --run   "python scripts/my_run.py --out {out}/run"
```

## Claude Code & Claude Desktop (Anthropic)

Connect Anthropic Claude Code or Claude Desktop to the Graft Robotics Workbench MCP Apps server (`io.modelcontextprotocol/ui`) for interactive swept-path collision previews, `ROBOT.md` cells signed with ML-DSA-65 and Ed25519, and offline compliance checks. Every session starts in read-only **`L0_OBSERVE`** mode (**0 PL/SIL** credit; keep a hardwired **ISO 13850** E-stop within reach whenever hardware has power).

**Claude Code Plugin (recommended):**

```text
/plugin marketplace add craigm26/robot-gate
/plugin install graft-robotics@graft-robotics
```

This installs the `graft-robotics` MCP server (`.mcp.json`), SessionStart and PreToolUse safety hooks (`hooks/claude-hooks.json`), skills, `cell-auditor` agent, and slash commands (`/graft-robotics:setup-cell`, `/graft-robotics:preflight`, `/graft-robotics:diagnose`, `/graft-robotics:compliance`, `/graft-robotics:hold`).

**Claude Code CLI (`claude mcp add`):**

```bash
claude mcp add graft-robotics \
  -e GRAFT_CELL_URL=http://127.0.0.1:8785 \
  -e GRAFT_GATEWAY_URL=http://127.0.0.1:8080 \
  -- node /path/to/robot-gate/scripts/workbench-mcp.mjs
```

**Claude Desktop (`claude_desktop_config.json`):**

```bash
# Preview the config snippet for macOS, Linux, or Windows (no files modified)
node scripts/install-claude-desktop.mjs

# Merge graft-robotics into claude_desktop_config.json with backup
node scripts/install-claude-desktop.mjs --write
```

See [docs/CLAUDE_DESKTOP.md](docs/CLAUDE_DESKTOP.md) for OS-specific config paths, manual JSON snippets, and MCP Apps UI details.

## Antigravity & Gemini CLI

- **Antigravity Plugin:** Configured via [`.antigravity-plugin/plugin.json`](.antigravity-plugin/plugin.json), [`mcp_config.json`](mcp_config.json), and [`hooks.json`](hooks.json).
- **Gemini CLI Extension:** Configured via [`gemini-extension.json`](gemini-extension.json) and [`GEMINI.md`](GEMINI.md).
- **Interactive Setup Guides:** <https://graftrobotics.ai/connect/>

## What it is not

Software only, with no PL or SIL rating (0 PL/SIL). It does not make a robot compliant, approved, or safe. Keep a hardwired ISO 13850 emergency stop within reach whenever a robot has power, and do your own risk assessment.

Our goal is full compliance for AI-driven robots. Today these tools cover pre-flight checks and the evidence records; the rest of a technical file is still your work.

## Tests

```
cd robot-gate && uv run --all-extras --with graft-core pytest -q
cd graft-core && cargo test
cd graft-verify && cargo test
```

## Licence

Apache-2.0. See [LICENSE](LICENSE).

## Contact

support@graftrobotics.ai
