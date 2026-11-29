# robot-gate, graft-core and graft-verify

Open-source tools from [Graft Robotics](https://graftrobotics.ai) for robots driven by AI models.

| Folder | What it is | Install |
| --- | --- | --- |
| [`robot-gate/`](robot-gate/) | Pre-flight check for a robot cell. Tests the limits in `ROBOT.md` before motion is allowed, signs a receipt for each check, and builds an evidence pack (cell passport, receipts, hazard list). | `uvx robot-gate demo --ros2` |
| [`graft-core/`](graft-core/) | Optional Rust version of the path check and a record verifier, used by robot-gate when installed. | `uvx --with graft-core robot-gate ...` |
| [`graft-verify/`](graft-verify/) | Rust checks for cell passports, the public log and RCAN signer key files. | Rust crate |

Setting up an SO-ARM101 from scratch, including registering it with the Robot Registry Foundation: <https://graftrobotics.ai/start/>.

## What it is not

Software only, with no PL or SIL rating. It does not make a robot compliant, certified or safe. Keep a hardwired emergency stop within reach whenever a robot has power, and do your own risk assessment.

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
