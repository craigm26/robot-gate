# Google's robotics plugin and Graft: what each keeps

Decided 2026-12-18, after Google DeepMind released Gemini Helium and the Antigravity Robotics & Hardware
Engineering plugins (`google-deepmind/robotics-antigravity-plugin`, Apache-2.0). Google ships bring-up,
calibration, perception, motion planning and MuJoCo simulation, and will keep improving them. Graft stops
building its own versions and sits underneath: the signed limits, the check on every move, the person's
approval, HOLD, and the records.

| Area | Google plugin | Graft | Decision |
|---|---|---|---|
| SO-101 / YAM / FR3 bring-up, servo discovery | `so101-bringup`, `i2rt-yam-bringup`, `fr3-duo-control` | `setup-robot-cell` hardware inspection | Use Google's (torque-off, before robot-gate owns the bus). Graft keeps cell scaffolding and signing. |
| Camera and workspace calibration | `workspace-calibration` (ChArUco, surface z, hand-eye) | none of its own | Use Google's. |
| Object localization, visual servoing, grasp strategy | `rgb-object-localization`, `visual-servoing`, `pick-and-place` | `get_scene_marks` / `annotate_scene` built-in vision | Google first. Built-in vision stays as the fallback when Google's plugin is absent; frozen. |
| Motion planning | `motion-planning` | none of its own | Use Google's for waypoints; every waypoint still goes through robot-gate. |
| Simulation, RL, sim-to-real | MuJoCo Studio, `mujoco-playground`, `sim2real-gauntlet` | Workbench SIM mode, `sim_handoff.json`, `trainer/` | Google first. Workbench SIM and `trainer/` frozen: fixes only, no new features. |
| Limits (ROBOT.md, Envelope 0.2), swept-path check, deny codes | none (advisory rules, per-robot helpers the model calls) | robot-gate, graft-core | Graft. This is the product. |
| Person's approval (Face ID), HOLD only a person releases | none | robot-gate, HearAura, GraftAssistKit | Graft. |
| Audit chain, passports, change check, compliance pack | none | robot-gate, graft-verify, graftrobotics.ai | Graft. |

How they meet on a cell: `skills/google-robotics-on-gated-cell` and `rules/gated-cell-bus-owner.md` (for Gemini in
Antigravity), and CLAUDE.md section 3 (for Claude). Google's skills plan; moves are proposals to robot-gate;
`examples/gemini-so101/gated_so101.py` is the proposer for scripts.

Frozen means: kept working, no new features, removal decided later (after the Claude directory review clears).
