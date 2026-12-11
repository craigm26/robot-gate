# Viewing the world model in Blender

`scripts/world-model-blender.mjs` writes the robot-gate world model as a glTF 2.0 scene that
Blender opens (File > Import > glTF 2.0), and that Blender MCP can load for Claude or Gemini.
It is a picture: editing the scene in Blender changes no signed bound, keep-out or plan, and
nothing in it reaches a robot. robot-gate (`:8785`) stays the only thing that moves servos.

```bash
node scripts/world-model-blender.mjs --dir ~/bob                     # .robot-gate/world_model_sweep/scene.gltf
node scripts/world-model-blender.mjs --dir ~/bob --mesh live.obj     # add a sensor-fused .obj mesh
```

In Blender, or through Blender MCP's code tool:

```python
import bpy
bpy.ops.import_scene.gltf(filepath="/home/you/bob/.robot-gate/world_model_sweep/scene.gltf")
```

## What is in the scene

The boxes come from the same resolvers as the MuJoCo scene (`world-model-sim.mjs`), so a keep-out
in Blender is the keep-out MuJoCo collides with; a test checks this box by box.

- the tabletop, the robot base, the signed keep-in volume (translucent green)
- every signed keep-out (translucent red)
- every correlated entity from the sweep; open containers as a floor and four walls
- every camera, posed from its sweep transform, as a Blender camera you can look through
- optional sensor-fused `.obj` meshes (`--mesh`)

Each object carries custom properties (glTF `extras`): `graft_kind`, `graft_collision`,
`graft_provenance`, `graft_position_source`, `graft_dimensions_source`, and `graft_guessed`.

## Guessed geometry

When the sweep had no measurement for an entity's position or size, the MuJoCo bridge fills it
in with a fallback box. Those objects are named "(guessed)", drawn in translucent magenta, and
carry `graft_guessed: true`. A camera with no sweep transform is placed at a default and is
also marked guessed.

## Not yet

- The SO-ARM101 links are not in the scene yet; joint angles are in the sweep frames.
- Nothing flows from Blender back into robot-gate. If that is ever added, it must follow one
  rule: geometry filled in by a person or a model may add obstacles and never clear space.
- Unscanned space: `MultiSensorWorldModel.check_swept_path_against_live_meshes` returns clear
  when no live mesh exists yet. The signed envelope still applies; whether an empty world model
  should count as occupied is an open decision, not changed here.

0 PL/SIL. Never replaces a hardwired ISO 13850 emergency stop or an ISO 12100 risk assessment.
