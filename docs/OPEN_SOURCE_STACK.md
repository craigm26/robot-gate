# Graft Robotics Open-Source Stack (Core Specs + Strictly Opt-In Layers)

Graft Robotics is built on a two-layer open-source robotics architecture: an **offline-first Open-Source Spec Core** that runs locally with zero forced dependencies or outbound network calls, paired with **Strictly Opt-In Ecosystem Layers** that stay disabled (`enabled: false`) until an operator explicitly enables or installs them.

> **Safety Boundary (0 PL/SIL):** Every software check across this stack (swept-path and whole-arm link collision checks, ML-DSA-65 + Ed25519 signatures on `ROBOT.md` and `envelope.json`, `gate.yaml` rules, audit chains, and optional gateways) provides **0 PL/SIL** functional-safety credit. Software checks never replace a dedicated hardware safety controller, physical guarding, an integrator risk assessment, or a hardwired **ISO 13850** Emergency Stop (E-stop) within reach.

---

## Layer 1: Open-Source Spec Core (Active, Offline by Default)

Every `robot-gate` installation and every cell scaffolded by the Antigravity, Claude, or Gemini Workbench plugin runs on these open-source core foundations out of the box, completely offline with local hybrid keys (ML-DSA-65 + Ed25519) and starting in read-only **`L0_OBSERVE`** mode:

| Component | Spec / Role | Behavior |
| --- | --- | --- |
| **`bounded-embodiment`** | Envelope 0.2 (`graft.envelope/0.2`) + RFC 8785 JCS + ML-DSA-65 + Ed25519 | Canonical JSON workspace bounds, keep-out volumes, and local signature verification (both halves must verify) |
| **`ROBOT.md/1.1`** | Signed machine-readable cell charter | Frontmatter limits, trust policy, 0 PL/SIL boundary, and pqc-hybrid-v1 footer signature (ML-DSA-65 + Ed25519) |
| **`graft-core`** | Deterministic swept-path & whole-arm collision kernel | Rust PyO3 kernel where prebuilt wheels ship, with a parity pure-Python fallback |
| **`graft-verify`** | Offline Rust verifier crate | Independent verification of cell passports, hash-chained audit logs, and optional RCAN signer key files |

Cross-engine parity is enforced across all three runtimes: a cell scaffolded in Node.js (`scripts/cell-scaffolder.mjs` via the MCP Workbench) verifies offline under Python `robot-gate verify --dir <cell>` (`bounded-embodiment`) and Rust `graft-verify`.

---

## Layer 2: Strictly Opt-In Ecosystem Layers (Off by Default)

Higher-level open-source integrations are **strictly opt-in**. Default installs (`robot-gate` or `robot-gate[server]`), default cell scaffolding, and default SSH fleet provisioning never install, enable, or contact these layers unless the operator explicitly selects them.

| Layer | Purpose | Default State | Opt-In Install Extra / Flag |
| --- | --- | --- | --- |
| **`robot-md-gateway`** (`:8080`) | Loopback bearer-token and ISO 10218-2 SPOC enforcement gateway | `enabled: false` | `uv tool install "robot-gate[gateway]"` / `robot-gate init --with-gateway` |
| **`robot-md`** | `ROBOT.md` CLI toolchain + gateway bundle | `enabled: false` | `uv tool install "robot-gate[robot-md]"` / `robot-gate init --with-robot-md` |
| **`RCAN`** (`rcan-keys.json`) | Signed key-set verification (`/.well-known/rcan-keys.json`) | `enabled: false` | `uv tool install "robot-gate[rcan]"` / `robot-gate init --with-rcan` |
| **`RRF`** Key Resolver | Robot Registry Foundation key resolution (offline local keys remain default) | `enabled: false` | `robot-gate init --rrf-url https://robotregistryfoundation.org` |
| **`castor-hal`** | Serial / CAN / ROS 2 hardware abstraction layer | `enabled: false` | `uv tool install "robot-gate[hal]"` / `robot-gate init --with-hal` |

### Exact `pip` / `uv` Optional Extras

Defined in [`robot-gate/pyproject.toml`](../robot-gate/pyproject.toml):

```bash
# Lean offline core only (bounded-embodiment + ROBOT.md/1.1 + graft-core)
uv tool install robot-gate

# Core + local FastAPI cell bridge (:8785) & Graft Bench UI
uv tool install "robot-gate[server]"

# Strictly opt-in extras (install only what you choose)
uv tool install "robot-gate[gateway]"    # robot-md-gateway (:8080)
uv tool install "robot-gate[robot-md]"   # robot-md CLI + robot-md-gateway
uv tool install "robot-gate[rcan]"       # RCAN signer key-set support
uv tool install "robot-gate[hal]"        # castor-hal (Serial / CAN / ROS 2)

# Convenience bundle when you intentionally want server + robot-md + rcan together
uv tool install "robot-gate[stack]"      # robot-gate[server,robot-md,rcan]
```

---

## `gate.yaml` Opt-In `integrations:` Schema

Every newly initialized or scaffolded cell writes an explicit `integrations:` block in `gate.yaml` with every optional layer disabled by default:

```yaml
integrations:
  robot_md_gateway:
    enabled: false
  robot_md:
    enabled: false
  rcan:
    enabled: false
  rrf:
    enabled: false
    url: null
  castor_hal:
    enabled: false
```

---

## CLI Usage: `robot-gate stack`, `robot-gate init`, and `robot-gate verify`

### Inspect Active Core Specs & Opt-In Layer Status (Offline)

`robot-gate stack` inspects the local environment and cell `gate.yaml` with **zero outbound network calls**:

```bash
# Human-readable open-source stack lineage & opt-in status
robot-gate stack --dir .

# Machine-readable JSON output (matches Workbench MCP ossStack schema)
robot-gate stack --dir . --json
```

### Initialize a Cell (Core-Only vs. Explicit Opt-In)

```bash
# Default: offline core only (all opt-in integrations remain enabled: false)
robot-gate init --dir ./my-cell --preset so-arm101

# Explicit opt-in: enable only the specific layers you want
robot-gate init --dir ./my-cell --preset so-arm101 \
  --with-gateway \
  --with-robot-md \
  --with-rcan \
  --rrf-url https://robotregistryfoundation.org \
  --with-hal
```

### Verify a Cell Offline Across Engines

```bash
# Verify ROBOT.md/1.1 signature (ML-DSA-65 + Ed25519), bounded-embodiment Envelope 0.2 JCS signature,
# gate.yaml, and hash-chained audit_log.jsonl completely offline
robot-gate verify --dir ./my-cell
```

---

## Workbench UI & SSH Provisioning

- **Charter tab (`Open-Source Stack Lineage` card):** Displays active offline core specs (`bounded-embodiment`, `ROBOT.md/1.1`, `graft-core`) alongside every strictly opt-in layer with live `ACTIVE` / `INSTALLED` / `OPT-IN · OFF` badges and 1-click Copy install commands.
- **Bench tab (`Network Robots & Agentic Devices`):** Default SSH provisioning installs only core `robot-gate[server]` (`bounded-embodiment`) and the plugin starting in `L0_OBSERVE`. Operators can check individual opt-in boxes (`robot-md + robot-md-gateway (:8080)`, `RCAN key-set (rcan)`, `RRF key resolver`, `castor-hal`) only when desired.
