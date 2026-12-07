# Graft Robotics Open-Source Stack (Offline Core + Strictly Opt-In Layers)

Graft Robotics uses a two-layer open-source architecture: an **offline-first Open-Source Spec Core** (zero forced dependencies or outbound network calls) paired with **Strictly Opt-In Ecosystem Layers** (`enabled: false` by default).

> **Safety Boundary (`0 PL/SIL`):** Every software check across this stack (swept-path/whole-arm checks, ML-DSA-65 + Ed25519 `ROBOT.md` & `envelope.json` signatures, `gate.yaml` rules, audit chains, LiDAR depth, servo load sensing, and optional gateways) provides **0 PL/SIL** functional-safety credit and never replaces a hardware safety controller, physical guarding, risk assessment, or a hardwired **ISO 13850** Emergency Stop (E-stop).

## Layer 1: Open-Source Spec Core (Active Offline by Default)

Every `robot-gate` install and Workbench-scaffolded cell runs offline with local hybrid keys (ML-DSA-65 + Ed25519) starting in read-only **`L0_OBSERVE`** mode:

| Component | Spec / Role | Behavior |
| --- | --- | --- |
| **`bounded-embodiment`** | Envelope 0.2 (`graft.envelope/0.2`) + RFC 8785 JCS + `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) | Canonical JSON workspace bounds, keep-outs, and local hybrid verification (both halves must verify) |
| **`ROBOT.md/1.1`** | Signed machine-readable cell charter | Frontmatter limits, trust policy, `0 PL/SIL` boundary, `pqc-hybrid-v1` footer signature (ML-DSA-65 + Ed25519) |
| **`graft-core`** | Deterministic swept-path & whole-arm collision kernel | Rust PyO3 wheel where available, with pure-Python parity fallback |
| **`graft-verify`** | Offline Rust verifier crate | Independent verification of passports, SHA-256 audit chains, and optional RCAN keys |

Cross-engine parity is enforced across JS (`scripts/cell-scaffolder.mjs`), Python (`robot-gate verify`), and Rust (`graft-verify`).

## Layer 2: Strictly Opt-In Ecosystem Layers (Default OFF)

Default installs (`robot-gate` or `robot-gate[server]`), cell scaffolding, and SSH provisioning never install, enable, or contact these layers unless explicitly chosen:

| Layer | Purpose | Default | Opt-In Extra / Flag |
| --- | --- | --- | --- |
| **`robot-md-gateway`** (`:8080`) | Loopback bearer-token + ISO 10218-2 SPOC gateway | `enabled: false` | `robot-gate[gateway]` / `--with-gateway` |
| **`robot-md`** | `ROBOT.md` CLI toolchain + gateway bundle | `enabled: false` | `robot-gate[robot-md]` / `--with-robot-md` |
| **`RCAN`** (`rcan-keys.json`) | Signed key-set verification (`/.well-known/rcan-keys.json`) | `enabled: false` | `robot-gate[rcan]` / `--with-rcan` |
| **`RRF`** Key Resolver | Robot Registry Foundation key resolution (local keys remain default) | `enabled: false` | `--rrf-url https://robotregistryfoundation.org` |
| **`castor-hal`** | Serial / CAN / ROS 2 hardware abstraction layer | `enabled: false` | `robot-gate[hal]` / `--with-hal` |

**Optional local perception & simulation add-ons (strictly opt-in, `0 PL/SIL`):**
- **OAK-D Lite depth sidecar (`:8787`, `GRAFT_DEPTH_URL`):** `sidecars/oakd-depth/oakd_depth.py`
- **iPhone Pro LiDAR / Side Cam (`:8788`/`:8789`, `GRAFT_LIDAR_URL`, `graft.lidar_sensor/0.1`):** `scripts/lidar-sensor-bridge.mjs` paired with SwiftPM library `ios/GraftEyeKit/` (wrapped by `ios/GraftEye/`)
- **Google `robotics` plugin & MuJoCo Studio:** Passively detected when installed; used strictly for perception, calibration, planning, and simulation rehearsal via `.robot-gate/sim_handoff.json`. `robot-gate` (`:8785`) remains the sole physical actuator bus owner.

## Optional Extras (`robot-gate/pyproject.toml`)

```bash
uv tool install robot-gate               # Lean offline core only
uv tool install "robot-gate[server]"     # Core + FastAPI cell bridge (:8785) & Graft Bench
uv tool install "robot-gate[gateway]"    # Opt-in: robot-md-gateway (:8080)
uv tool install "robot-gate[robot-md]"   # Opt-in: robot-md CLI + gateway
uv tool install "robot-gate[rcan]"       # Opt-in: RCAN signer key-sets
uv tool install "robot-gate[hal]"        # Opt-in: castor-hal (Serial / CAN / ROS 2)
uv tool install "robot-gate[stack]"      # Opt-in bundle: server + robot-md + rcan
```

## `gate.yaml` Opt-In `integrations:` Schema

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

## CLI Reference (`stack`, `init`, `verify`)

```bash
# Inspect active core + opt-in status offline (zero network calls)
robot-gate stack --dir .
robot-gate stack --dir . --json

# Initialize offline core only (all opt-in integrations OFF)
robot-gate init --dir ./my-cell --preset so-arm101

# Explicit opt-in initialization
robot-gate init --dir ./my-cell --preset so-arm101 \
  --with-gateway --with-robot-md --with-rcan \
  --rrf-url https://robotregistryfoundation.org --with-hal

# Offline cross-engine verification (ROBOT.md/1.1, Envelope 0.2 JCS, gate.yaml, SHA-256 audit log)
robot-gate verify --dir ./my-cell
```

## Workbench UI & SSH Provisioning

- **Charter tab (`Open-Source Stack Lineage`):** Shows offline core specs alongside opt-in layers (`ACTIVE` / `INSTALLED` / `OPT-IN · OFF`) with 1-click install commands.
- **Bench tab (`Network Robots & Agentic Devices`):** Default SSH provisioning installs core `robot-gate[server]` starting in `L0_OBSERVE`; opt-in layers are checkbox-gated only when selected.
