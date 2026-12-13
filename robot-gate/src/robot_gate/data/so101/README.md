# SO-101 arm model (vendored)

`so101_new_calib.urdf` is the official SO-101 robot description from
[TheRobotStudio/SO-ARM100](https://github.com/TheRobotStudio/SO-ARM100)
(`Simulation/SO101/so101_new_calib.urdf`, fetched 2026-12-12), licensed under the Apache License 2.0.
`LICENSE` in this folder is a copy of that licence. The only change is a comment block at the top
of the file that names the source and the licence. Mesh files are not included: robot-gate reads
only the joints (origins, axes, limits) to compute forward and inverse kinematics
(`robot_gate/arm_model.py`).
