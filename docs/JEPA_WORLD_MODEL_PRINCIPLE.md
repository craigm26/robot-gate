# Graft Robotics Principle: Latent World-Model Perception (JEPA) Above a Deterministic Gate

Graft Robotics separates **perception and short-horizon physical prediction** from **spatial authority and human approval**. Joint Embedding Predictive Architectures (JEPA), including spherical 360-degree perception (`360-JEPA`) and latent trajectory planning (`Fast-JEPA`), sit strictly upstream in the opt-in Tier-1 / Tier-2 perception cascade. They compress raw camera, depth, and thermal streams into compact, zero-pixel facts and candidate trajectories. Every physical motion still passes through the deterministic Tier-0 pre-flight gate (`robot-gate`), signed `ROBOT.md` bounds, human confirmation, and the robot's declared stop means.

> **Hardware Safety Boundary (`0 PL/SIL`):**
> - Latent encoders, world-model planners, `.graftmem.json` memory packs, Qwiic thermal/ToF arrays, and `robot-gate` software checks provide **0 PL/SIL** functional-safety credit.
> - They never replace a dedicated hardware safety controller, physical guarding, an ISO 12100 risk assessment, or a hardwired **ISO 13850** emergency stop where the risk assessment calls for one.
> - Only claim what has been run: simulation rollouts and unit tests verify software contracts, not live physical cell performance.

---

## Why This Principle Matters

Most robot-AI stacks either pipe raw video straight into a slow cloud vision-language model (high latency, privacy exposure, fragile 2D perspective assumptions) or let an opaque end-to-end neural policy drive motors directly (no inspectable spatial boundary, no auditable change record).

Graft applies six binding engineering principles to keep latent world models fast, private, inspectable, and subordinate to deterministic bounds:

### 1. Predict in Latent Space, Act Through a Deterministic Gate
- World models (`360-JEPA`, `Fast-JEPA`, ONNX embedders) operate in compact learned embedding space on the local robot or bench host to absorb camera roll, wide-angle fisheye warp, and short-horizon obstacle dynamics without pixel reconstruction.
- They output only **proposals and structured observations** (candidate velocity twists, clearance estimates, anomaly scores, hazard flags).
- Tier-0 `robot-gate` (`graft-core` Envelope 0.2 swept-path checks, velocity/joint clamps, `ZoneLease`, `ROBOT.md` signature verification, and human approval) remains the sole path to actuation.

### 2. Zero Pixels Across the Decision Boundary (`<= 4096 B`)
- Raw RGB frames, fisheye images, 360-degree equirectangular panoramas, depth maps, and 2D thermal matrices stay on the local robot or bench host in RAM.
- Only a compact, schema-validated JSON summary (`graft.jepa_observation/0.1`, `pixels_included: false`, `<= 4096 B`) crosses into higher-level decision layers such as closed-vocabulary planners (`BrainsKit`), phone/Watch interfaces, or Remote-NOC read-only screens.
- Any payload carrying forbidden pixel keys (`image`, `image_base64`, `jpeg`, `png`, `rgb`, `raw_frame`, `erp_image`, `camera_frame`) is rejected fail-closed.

### 3. Monotonic Safety Invariant (Narrow Only, Never Widen)
- A world model, memory entry, or thermal sensor can **tighten** behavior: trigger a `software_hold`, veto a defective part, flag human presence (`HOLD_HAND_INTRUSION`), or request a re-approach.
- It can **never** widen signed `ROBOT.md` workspace bounds, shrink keep-out zones, clear a person-latched `HOLD`, bypass `L0_OBSERVE`, or override a deterministic Tier-0 `DENY`.

### 4. Offline Layer 1 Core (0 MB Weight Bloat, Default OFF, SHA-256 Pinned)
- Base `robot-gate` installs carry zero ML weights and make zero outbound network calls.
- JEPA adapters are opt-in Layer 2 components registered in signed `.graftmem.json` packs (`pqc-hybrid-v1`: ML-DSA-65 + Ed25519) using explicit adapter kinds and backends:
  - Adapter kinds: `jepa_world_model`, `jepa_360_encoder`
  - Loopback sidecar backend: `jepa_sidecar` (`127.0.0.1`, `localhost`, or `::1` only; non-loopback endpoints are refused fail-closed)
- Every external checkpoint or ONNX file requires a verified 64-hex SHA-256 digest before load or activation (`robot-gate model register` / `robot-gate model verify --require-pq`). Any 1-byte tamper fails closed.

### 5. Decoupled Perception and Fail-Closed Sensor Health
- High-rate perception daemons run on their own sockets and ports, completely decoupled from low-level motor control loops (for example `thermald` on `/run/thermald.sock` and `:7789`, separate from `robotd` on `/run/robotd.sock` and `robot-gate` on `:8785`).
- Sensor frames carry explicit status, valid-zone fraction, monotonic sequence numbers, and staleness TTLs. A disconnected bus (`status="i2c_error"`), mostly invalid grid (`valid_fraction < 0.5`), or expired frame (`age_s > max_age_s`) marks `trustworthy: false` and never silently reads as "clear" or "cool".

### 6. Swappable Specialist Hardware Under One Signed Change Record
- Separating perception from actuation lets a cell swap low-cost specialist sensors (such as wide-FOV MIPI-CSI-2 fisheye lenses, overhead 360-degree UVC aisle cameras, or Qwiic I2C MLX90640 / AMG8833 thermal arrays) or upgrade world-model weights as open weights mature, without rewriting downstream decision vocabularies or gate boundaries.
- Every pack swap, adapter pin change, or sensor addition is hashed into `robot-gate change` (`memory_pack_sha256`, `adapter_sha256`, `ROBOT.md` signature) so the cell record stays factual and verifiable offline.

---

## Architecture in the 4-Tier Latency Cascade

```text
  Local Sensors on Robot / Bench Host (0 PL/SIL inputs, RAM-only)
  - Wide-FOV CSI-2 RGB / Overhead 360 UVC / 8x8 ToF / Qwiic MLX90640 Thermal
                                     |
                                     v
  +-------------------------------------------------------------------------+
  | T1 / T2: Opt-In JEPA & World-Model Perception (Loopback, SHA-256 Pinned)|
  |   - jepa_360_encoder  : roll- and yaw-invariant 32-D latent embedding   |
  |   - jepa_world_model  : Fast-JEPA latent trajectory / clearance scoring |
  |   - .graftmem.json    : sub-ms T1 similarity & hazard veto recall       |
  |   - microduck_thermal : /v1/microduck/thermal RAM ingest + ToF fusion   |
  +-------------------------------------------------------------------------+
                                     |
              graft.jepa_observation/0.1 (<= 4096 B, ZERO pixels)
                                     v
  +-------------------------------------------------------------------------+
  | Decision Layer (Closed Vocabulary, e.g. BrainsKit / Operator Agent)     |
  |   - Proposes one bounded action from a closed list or software_hold     |
  +-------------------------------------------------------------------------+
                                     |
                                     v
  +-------------------------------------------------------------------------+
  | T0: Deterministic Gate (ALWAYS ACTIVE - Layer 1 Offline Core, 0 PL/SIL) |
  |   - Signed ROBOT.md (pqc-hybrid-v1), Envelope 0.2, ZoneLease, HOLD      |
  |   - Human confirmation + declared stop means (hardwired ISO 13850)      |
  +-------------------------------------------------------------------------+
```

---

## CLI and Adapter Registry Reference

Register and verify SHA-256 pinned JEPA adapters inside a cell's signed `.graftmem.json` pack:

```bash
# Register a locally pinned 360-JEPA encoder or Fast-JEPA world model (0 PL/SIL)
robot-gate model register --dir . \
  --id cell-jepa-world-v1 \
  --kind jepa_world_model \
  --backend jepa_sidecar \
  --base-model fast-jepa-cem-v1 \
  --ref .robot-gate/memory/adapters/fast_jepa.onnx

robot-gate model register --dir . \
  --id cell-jepa-360-v1 \
  --kind jepa_360_encoder \
  --backend onnxruntime \
  --base-model 360-jepa-spherical-v1 \
  --ref .robot-gate/memory/adapters/jepa_360.onnx

# Offline verify pack signature (ML-DSA-65 + Ed25519) and on-disk SHA-256 digests
robot-gate model verify --dir . --require-pq

# Inspect live Qwiic MLX90640 thermal telemetry from robot-gate (:8785) or /run/thermald.sock
robot-gate microduck thermal --watch
```

---

## Current Verification Status (Factual)

| Component | Verification Status | Evidence / Test Suite |
| --- | --- | --- |
| `jepa_world_model`, `jepa_360_encoder`, `jepa_sidecar` adapter registry & `pqc-hybrid-v1` signing | Verified offline (Python + Node.js) | `robot-gate/tests/test_jepa_adapter_registry.py`, `scripts/cell-memory.mjs` |
| `/v1/microduck/thermal` RAM ingest, fail-closed validation, ToF fusion, Remote-NOC 403, Unix socket client | Verified offline (pytest + FastAPI TestClient) | `robot-gate/tests/test_microduck_thermal.py` |
| 360-degree overhead ERP stitching, fisheye roll invariance, Fast-JEPA clearance scoring, zero-pixel `graft.jepa_observation/0.1` (`<= 4096 B`), `thermald` daemon | Verified in MuJoCo simulation & local loopback tests | `craigm26/DuckOps` (`sim/studio/test_jepa_autonomy.py`, `sim/studio/test_thermal_streaming.py`, `test/jepa-contract.test.mjs`) |
| Live physical Qwiic MLX90640 (`0x33` on `/dev/i2c-pihat`) and external pretrained 360-JEPA weights on hardware | Pending physical hardware run | No live physical bench record yet; drivers and systemd unit prepared in `craigm26/DuckOps` |

---

## Related Documentation

- [CELL_MEMORY_AND_MODELS.md](CELL_MEMORY_AND_MODELS.md): 4-tier Latency Cascade, signed `.graftmem.json` schema, and Colab sleep-time consolidation.
- [OPEN_SOURCE_STACK.md](OPEN_SOURCE_STACK.md): Offline Layer 1 core vs opt-in Layer 2 integrations.
- [OPENAI_AND_ANTHROPIC_INTEROP.md](OPENAI_AND_ANTHROPIC_INTEROP.md): Multi-vendor planner interop and DuckOps demo stage.
- [GATE_HOST_HARDENING.md](GATE_HOST_HARDENING.md): Separate-user host isolation and loopback boundaries.
