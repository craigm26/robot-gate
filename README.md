# robot-gate, graft-core and graft-verify

Open-source tools from [Graft Robotics](https://graftrobotics.ai) for robots driven by AI models.

| Folder | What it is | Install |
| --- | --- | --- |
| [`robot-gate/`](robot-gate/) | Pre-flight check for a robot cell. Tests the limits in `ROBOT.md` before motion is allowed, signs a receipt for each check, and builds an evidence pack (cell passport, receipts, hazard list). | `uvx robot-gate bench --open` |
| [`graft-core/`](graft-core/) | Optional Rust version of the path check and a record verifier, used by robot-gate when installed. | `uvx --with graft-core robot-gate ...` |
| [`graft-verify/`](graft-verify/) | Rust checks for cell passports, the public log and RCAN signer key files. | Rust crate |

Setting up an SO-ARM101 from scratch, including registering it with the Robot Registry Foundation: <https://graftrobotics.ai/start/>.

## Try it: Graft Bench

```bash
uvx robot-gate bench --open
```

A web page that runs a robot, films it from every camera you connect, and signs one record of what happened. The demo needs no robot: a simulated desk arm makes six planned moves, each one goes through robot-gate's path check before it runs, and the two that leave the workspace or cross a keep-out zone are denied and never run.

![Graft Bench running the demo: four moves allowed, two denied, an iPhone recording](docs/graft-bench.png)

- **Any camera.** Your laptop webcam works on localhost. Add `--lan` and open the link on a phone to film from there too; each device uploads its recording when the run ends. `--camera /dev/video0` records a camera plugged into the machine running the bench.
- **One signed record.** `bench-record.json` lists every move and verdict, every camera recording and every file the run wrote, each with its SHA-256, signed with Ed25519 over RFC 8785 canonical JSON. Check it offline with `robot-gate bench --verify <folder>`. Change one byte of a video and the check fails.
- **Your own robot.** `--check` and `--run` wrap your hardware scripts. When your script asks for a typed confirmation, the page shows the question and passes on exactly what the person types; the bench never answers for them. Run it at the robot, with the hardwired stop in reach.

```bash
robot-gate bench --lan --camera /dev/video0 \
  --check "python scripts/my_check.py --read-only --out {out}/check" \
  --run   "python scripts/my_run.py --out {out}/run"
```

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
