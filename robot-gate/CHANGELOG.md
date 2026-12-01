# Changelog

## [Unreleased]

### Added

- **Graft Bench (`robot-gate bench`).** A local web page that runs a robot, films
  it from every connected camera and signs one record of the run. Without
  `--run` it is a demo with a simulated arm: six planned moves, each checked by
  the swept-path kernel before it runs, two denied on purpose. Browsers record
  their own camera (localhost, or phones over self-signed HTTPS with `--lan`);
  `--camera DEVICE` records a camera on the host with ffmpeg. `--check`/`--run`
  wrap hardware scripts and forward typed confirmations from the page without
  ever answering for the operator. Each run writes `bench-record.json` (Ed25519
  over RFC 8785 canonical JSON, SHA-256 of every file) and
  `robot-gate bench --verify DIR` re-checks it offline. Standard library HTTP
  server, no new dependencies.

## [0.3.2] - 2026-11-30

### Changed

- **The Rust kernel (`graft-core`) also installs by default on Windows x86_64.**
  graft-core 0.2.0 now has a prebuilt Windows wheel. It was cross-built and
  checked (64-bit, exports the module entry point, links only Windows system
  libraries and `python3.dll`) but has not yet been run on Windows. If it fails
  to load, robot-gate uses the Python fallback, same verdicts; please report it.

## [0.3.1] - 2026-11-30

### Changed

- **The Rust kernel (`graft-core`) installs by default on Linux and macOS.** It
  was optional, so most installs ran the pure-Python path check, which is
  about 60 times slower (50 waypoints and 6 keep-out zones on a Raspberry Pi 5:
  44 us in Rust, 2.7 ms in Python, same verdict). graft-core 0.2.0 now ships
  prebuilt for Linux x86_64 and aarch64 (glibc 2.17 and later) and for macOS on
  Apple silicon and Intel. On other platforms, Windows included, robot-gate
  installs without it and uses the Python fallback, as before.

### Fixed

- `ci/cloudflare-build.sh` works with the bash 3.2 that macOS ships (it used
  `${1,,}`, which needs bash 4).
- The MuJoCo tests skip when the `sim` extra is not installed, instead of
  failing (MuJoCo 4 has no build for every platform, Intel macOS included).

## [0.3.0] - 2026-11-30

### Added

- **Change records** (`robot-gate change`, draft format 0.1). Every change to a cell gets one signed, hash-chained record that says what changed (limits, tool, hardware, task, checks, software, behaviour), whether each limit got stricter or looser, and whether the checks still pass. Records live in `.robot-gate/changes/` and are logged in the audit ledger. Commands: `change`, `change log`, `change verify`, `change status`, `change confirm`, `change reject`, with `--explain` and `--json`.
- **Foreseen changes** (`foreseen_changes.yaml`, draft 0.1). A signed file that declares which changes were planned for in the risk assessment and within what bounds (tighter limits only, listed tools, same-model hardware, tasks, software, behaviour). A change that matches is `inside`; one that does not is `review` and holds the cell until a named person confirms or rejects it. The file can be signed by a separate integrator key (`foreseen_public_key_path`). Commands: `robot-gate foreseen init|sign|show`.
- **Behaviour sources** (`behaviour.yaml`). Prompts, models and policies are recorded as behaviour changes. A foreseen rule of kind `behaviour` lets them change freely while the limits stay the same (`requires: [envelope_unchanged]`).
- `robot-gate change status --json` exits non-zero while a change is unrecorded, waiting for a person, or blocked, so a runtime can hold motion on it. robot-md-gateway 0.5.0a11 does this with `ROBOT_MD_MOTION_PRECHECK`.
- `robot-gate sign` re-signs ROBOT.md with the cell's existing key after an intended edit.

The records state facts. They never say whether a change is a substantial modification under EU 2023/1230; that decision stays with the manufacturer or integrator. The software has no safety rating.
