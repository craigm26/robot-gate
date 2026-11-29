"""Multi-Sensor Live World Model, Environment Mesh Reconstruction & Structural Mechanics Gate.

Eliminates physical failures BEFORE any actuator moves by combining:
  1. Multi-Sensor Networked Fusion (`SensorRegistry`): discovers and ingests observations
     from ANY available sensor — local OAK-D Pro RGB-D, networked LAN LiDARs on random shop
     PCs (`http://host:port` / UDP / ROS 2), 6-DoF wrist F/T sensors, and CNC PLC I/O —
     with extrinsic transforms, inverse-variance pose fusion, and fail-closed freshness TTLs.
  2. Live Environment Mesh Pipeline (`LiveVoxelMeshBuilder`): fuses 3D point clouds from
     multiple sensors into occupied voxels -> triangulated manifold `.obj` meshes + MuJoCo 4.0
     MJCF collision geometry so swept paths are checked against LIVE shop reality, not stale CAD.
  3. Material Strength, Payload & Grasping Mechanics (`evaluate_mechanics`): enforces known
     part mass, yield strength (MPa), crush limits (N), Coulomb friction (dry vs coolant-wet),
     jaw opening limits, and robot/cobot payload & torque ratings before dispatch.

All state mutations and verdicts are hash-chained with RFC 8785 JCS via `bounded_embodiment`.
"""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .bounded_bridge import (
    box_signed_distance_inside,
    graft_core_version,
    rust_kernel_active,
    sha256_canonical,
)
from .mechanics import (
    GRAVITY_MPS2,
    MATERIAL_LIBRARY,
    ROBOT_CAPACITIES,
    EndEffectorConfig,
    GraspIntent,
    GraspVerdict,
    KnownPartSpec,
    MaterialSpec,
    MechanicsVerdict,
    PartSpec,
    RobotCapacitySpec,
    evaluate_grasp_intent,
    evaluate_mechanics,
)
from .semantic_guard import SemanticWorldRegistry
from .sensor_fabric import SensorFabric

try:
    import graft_core as _graft_core
except ImportError:
    _graft_core = None


# ==============================================================================
# 1. KNOWN MATERIAL PROPERTIES & ROBOT STRUCTURAL CAPACITIES
#    (Re-exported from `robot_gate.mechanics` for 100% backwards compatibility)
# ==============================================================================


# ==============================================================================
# 2. MULTI-SENSOR NETWORKED REGISTRY & WEIGHTED POSE FUSION
# ==============================================================================
@dataclass
class SensorNode:
    sensor_id: str
    kind: str  # lidar_3d | rgbd_stereo | wrist_ft | plc_io | touch_probe | external_cam
    transport: str  # lan_http | lan_udp | ros2 | usb_local | modbus_tcp
    endpoint: str  # e.g. "http://192.168.1.42:9100/points" or "/dev/oakd0"
    frame_origin_m: tuple[float, float, float]
    frame_yaw_rad: float = 0.0
    pos_sigma_m: float = 0.015
    ttl_s: float = 5.0
    last_seen_epoch: float = 0.0
    frames_ingested: int = 0
    online: bool = True

    def is_fresh(self, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        return self.online and (t - self.last_seen_epoch) <= self.ttl_s

    def transform_point_to_world(self, p_local: Sequence[float]) -> tuple[float, float, float]:
        """Rigid SE(2)+Z extrinsic transform from sensor frame into cell world frame."""
        c, s = math.cos(self.frame_yaw_rad), math.sin(self.frame_yaw_rad)
        lx, ly, lz = float(p_local[0]), float(p_local[1]), float(p_local[2])
        wx = self.frame_origin_m[0] + c * lx - s * ly
        wy = self.frame_origin_m[1] + s * lx + c * ly
        wz = self.frame_origin_m[2] + lz
        return (wx, wy, wz)


@dataclass
class FusedObservation:
    entity_id: str
    pos_m: tuple[float, float, float]
    sigma_m: float
    contributors: list[str]
    state: str
    updated_at: float


# ==============================================================================
# 3. LIVE ENVIRONMENT MESH BUILDER (POINT CLOUDS -> VOXELS -> .OBJ -> MUJOCO 4.0)
# ==============================================================================
@dataclass(frozen=True)
class LiveObstacleMesh:
    mesh_id: str
    source_sensors: tuple[str, ...]
    voxel_size_m: float
    voxel_count: int
    vertex_count: int
    face_count: int
    bmin: tuple[float, float, float]
    bmax: tuple[float, float, float]
    obj_path: str
    mesh_sha256: str
    updated_at: float


def _is_valid_voxel_size(voxel_size_m: Any) -> bool:
    if isinstance(voxel_size_m, bool) or not isinstance(voxel_size_m, (int, float)):
        return False
    val = float(voxel_size_m)
    return math.isfinite(val) and val > 0.0


class LiveVoxelMeshBuilder:
    """Fuses 3D points from ANY networked LiDAR / RGB-D sensor into manifold `.obj` obstacle meshes.

    Automatically accelerates point-cloud voxelization & surface-culled OBJ generation with the
    native Rust `graft_core` PyO3 extension when installed, with a pure-Python fallback.
    """

    def __init__(self, voxel_size_m: float = 0.04):
        self.voxel_size_m = float(voxel_size_m)
        self._voxels: dict[tuple[int, int, int], set[str]] = {}
        self._raw_points: list[list[float]] = []
        self._sources: set[str] = set()
        self.last_engine: str = "none"

    def clear(self) -> None:
        self._voxels.clear()
        self._raw_points.clear()
        self._sources.clear()
        self.last_engine = "none"

    def ingest_world_points(self, sensor_id: str, points_world: Sequence[Sequence[float]]) -> int:
        if not _is_valid_voxel_size(self.voxel_size_m):
            return 0
        self._sources.add(sensor_id)
        if _graft_core is not None:
            pts = [
                [float(p[0]), float(p[1]), float(p[2])]
                for p in points_world
                if len(p) >= 3
                and math.isfinite(float(p[0]))
                and math.isfinite(float(p[1]))
                and math.isfinite(float(p[2]))
            ]
            self._raw_points.extend(pts)
            return len(pts)

        inv = 1.0 / self.voxel_size_m
        added = 0
        for p in points_world:
            if len(p) < 3:
                continue
            px, py, pz = float(p[0]), float(p[1]), float(p[2])
            if not (math.isfinite(px) and math.isfinite(py) and math.isfinite(pz)):
                continue
            sx, sy, sz = px * inv, py * inv, pz * inv
            if not (abs(sx) <= 1e8 and abs(sy) <= 1e8 and abs(sz) <= 1e8):
                continue
            vx = int(math.floor(sx))
            vy = int(math.floor(sy))
            vz = int(math.floor(sz))
            key = (vx, vy, vz)
            if key not in self._voxels:
                self._voxels[key] = {sensor_id}
                added += 1
            else:
                self._voxels[key].add(sensor_id)
        return added

    def build_obj_mesh(
        self, mesh_id: str, out_dir: Path, *, force_python: bool = False
    ) -> LiveObstacleMesh | None:
        """Emit surface-culled triangulated `.obj` mesh (external faces only) for MuJoCo 4.0 physics."""
        if not _is_valid_voxel_size(self.voxel_size_m):
            return None
        if not self._raw_points and not self._voxels:
            return None
        out_dir.mkdir(parents=True, exist_ok=True)
        s = self.voxel_size_m

        # Fast path: native Rust PyO3 kernel (`graft_core.build_voxel_mesh_obj`)
        if _graft_core is not None and not force_python and self._raw_points:
            built = _graft_core.build_voxel_mesh_obj(self._raw_points, s, mesh_id)
            if built is None:
                return None
            voxel_count, vertex_count, face_count, bmin_r, bmax_r, obj_text = built
            obj_path = out_dir / f"{mesh_id}.obj"
            obj_path.write_text(obj_text, encoding="utf-8")
            bmin = (round(float(bmin_r[0]), 4), round(float(bmin_r[1]), 4), round(float(bmin_r[2]), 4))
            bmax = (round(float(bmax_r[0]), 4), round(float(bmax_r[1]), 4), round(float(bmax_r[2]), 4))
            mesh_sha = sha256_canonical({
                "mesh_id": mesh_id,
                "voxels": int(voxel_count),
                "verts": int(vertex_count),
                "tris": int(face_count),
                "bmin": list(bmin),
                "bmax": list(bmax),
            })
            self.last_engine = f"rust:graft_core:{_graft_core.version()}"
            return LiveObstacleMesh(
                mesh_id=mesh_id,
                source_sensors=tuple(sorted(self._sources)),
                voxel_size_m=s,
                voxel_count=int(voxel_count),
                vertex_count=int(vertex_count),
                face_count=int(face_count),
                bmin=bmin,
                bmax=bmax,
                obj_path=str(obj_path),
                mesh_sha256=mesh_sha,
                updated_at=round(time.time(), 2),
            )

        # Pure-Python fallback (also used when force_python=True for parity benchmarks)
        occupied: set[tuple[int, int, int]]
        if self._voxels:
            occupied = set(self._voxels.keys())
            sources: set[str] = set(self._sources)
            for ss in self._voxels.values():
                sources.update(ss)
        else:
            inv = 1.0 / s
            occupied = set()
            for p in self._raw_points:
                if not (math.isfinite(p[0]) and math.isfinite(p[1]) and math.isfinite(p[2])):
                    continue
                sx, sy, sz = p[0] * inv, p[1] * inv, p[2] * inv
                if not (abs(sx) <= 1e8 and abs(sy) <= 1e8 and abs(sz) <= 1e8):
                    continue
                occupied.add((int(math.floor(sx)), int(math.floor(sy)), int(math.floor(sz))))
            sources = set(self._sources)
        if not occupied:
            return None

        # Six neighbor offsets & outward CCW quad vertex corners for each exposed voxel face
        FACES = (
            (( 1,  0,  0), ((1, 0, 0), (1, 1, 0), (1, 1, 1), (1, 0, 1))),
            ((-1,  0,  0), ((0, 0, 0), (0, 0, 1), (0, 1, 1), (0, 1, 0))),
            (( 0,  1,  0), ((0, 1, 0), (0, 1, 1), (1, 1, 1), (1, 1, 0))),
            (( 0, -1,  0), ((0, 0, 0), (1, 0, 0), (1, 0, 1), (0, 0, 1))),
            (( 0,  0,  1), ((0, 0, 1), (1, 0, 1), (1, 1, 1), (0, 1, 1))),
            (( 0,  0, -1), ((0, 0, 0), (0, 1, 0), (1, 1, 0), (1, 0, 0))),
        )

        vert_index: dict[tuple[int, int, int], int] = {}
        verts: list[tuple[float, float, float]] = []
        tris: list[tuple[int, int, int]] = []

        def get_v(ix: int, iy: int, iz: int) -> int:
            k = (ix, iy, iz)
            idx = vert_index.get(k)
            if idx is None:
                idx = len(verts) + 1  # OBJ 1-based indexing
                vert_index[k] = idx
                verts.append((ix * s, iy * s, iz * s))
            return idx

        min_x = min_y = min_z = math.inf
        max_x = max_y = max_z = -math.inf

        for vx, vy, vz in sorted(occupied):
            min_x = min(min_x, vx * s)
            min_y = min(min_y, vy * s)
            min_z = min(min_z, vz * s)
            max_x = max(max_x, (vx + 1) * s)
            max_y = max(max_y, (vy + 1) * s)
            max_z = max(max_z, (vz + 1) * s)
            for (dx, dy, dz), corners in FACES:
                if (vx + dx, vy + dy, vz + dz) in occupied:
                    continue
                v0 = get_v(vx + corners[0][0], vy + corners[0][1], vz + corners[0][2])
                v1 = get_v(vx + corners[1][0], vy + corners[1][1], vz + corners[1][2])
                v2 = get_v(vx + corners[2][0], vy + corners[2][1], vz + corners[2][2])
                v3 = get_v(vx + corners[3][0], vy + corners[3][1], vz + corners[3][2])
                tris.append((v0, v1, v2))
                tris.append((v0, v2, v3))

        lines = [f"# Graft Robotics live sensor-fused obstacle mesh: {mesh_id}"]
        for x, y, z in verts:
            lines.append(f"v {x:.5f} {y:.5f} {z:.5f}")
        for a, b, c in tris:
            lines.append(f"f {a} {b} {c}")
        obj_text = "\n".join(lines) + "\n"
        obj_path = out_dir / f"{mesh_id}.obj"
        obj_path.write_text(obj_text, encoding="utf-8")

        mesh_sha = sha256_canonical({
            "mesh_id": mesh_id,
            "voxels": len(occupied),
            "verts": len(verts),
            "tris": len(tris),
            "bmin": [round(min_x, 4), round(min_y, 4), round(min_z, 4)],
            "bmax": [round(max_x, 4), round(max_y, 4), round(max_z, 4)],
        })
        self.last_engine = "python:pure"
        return LiveObstacleMesh(
            mesh_id=mesh_id,
            source_sensors=tuple(sorted(sources)),
            voxel_size_m=s,
            voxel_count=len(occupied),
            vertex_count=len(verts),
            face_count=len(tris),
            bmin=(round(min_x, 4), round(min_y, 4), round(min_z, 4)),
            bmax=(round(max_x, 4), round(max_y, 4), round(max_z, 4)),
            obj_path=str(obj_path),
            mesh_sha256=mesh_sha,
            updated_at=round(time.time(), 2),
        )


_MUJOCO_MESH_CACHE_MAXSIZE = 64
_MUJOCO_MESH_CACHE_LOCK = threading.Lock()
# Maps (mesh_sha256, round(probe_radius_m, 6)) -> (MjModel, MjData, gid_obs, gid_prb, fromto_buf, entry_lock)
_MUJOCO_MESH_CACHE: OrderedDict[tuple[str, float], tuple[Any, Any, int, int, Any, threading.Lock]] = OrderedDict()


def clear_mujoco_mesh_cache() -> None:
    """Clear the compiled MuJoCo MjModel LRU cache (primarily for tests/benchmarks)."""
    with _MUJOCO_MESH_CACHE_LOCK:
        _MUJOCO_MESH_CACHE.clear()


def _get_or_compile_mujoco_mesh_model(
    mesh_sha256: str,
    obj_path: str,
    radius_m: float,
    mujoco_mod: Any,
    np_mod: Any,
) -> tuple[Any, Any, int, int, Any, threading.Lock]:
    key = (mesh_sha256, radius_m)
    with _MUJOCO_MESH_CACHE_LOCK:
        cached = _MUJOCO_MESH_CACHE.get(key)
        if cached is not None:
            _MUJOCO_MESH_CACHE.move_to_end(key)
            return cached

    xml = f"""<mujoco model="live_mesh_verify">
      <asset>
        <mesh name="obs_mesh" file="{obj_path}"/>
      </asset>
      <worldbody>
        <geom name="live_obstacle" type="mesh" mesh="obs_mesh"/>
        <body name="probe_body" mocap="true" pos="0 0 0">
          <geom name="probe_sphere" type="sphere" size="{radius_m:.6f}"/>
        </body>
      </worldbody>
    </mujoco>"""
    model = mujoco_mod.MjModel.from_xml_string(xml)
    data = mujoco_mod.MjData(model)
    gid_obs = int(mujoco_mod.mj_name2id(model, mujoco_mod.mjtObj.mjOBJ_GEOM, "live_obstacle"))
    gid_prb = int(mujoco_mod.mj_name2id(model, mujoco_mod.mjtObj.mjOBJ_GEOM, "probe_sphere"))
    fromto = np_mod.zeros(6, dtype=np_mod.float64)
    entry = (model, data, gid_obs, gid_prb, fromto, threading.Lock())

    with _MUJOCO_MESH_CACHE_LOCK:
        _MUJOCO_MESH_CACHE[key] = entry
        _MUJOCO_MESH_CACHE.move_to_end(key)
        while len(_MUJOCO_MESH_CACHE) > _MUJOCO_MESH_CACHE_MAXSIZE:
            _MUJOCO_MESH_CACHE.popitem(last=False)
    return entry


def verify_probe_against_mujoco_mesh(
    obstacle: LiveObstacleMesh,
    probe_xyz: Sequence[float],
    probe_radius_m: float = 0.035,
) -> tuple[bool, float, str]:
    """Compute exact MuJoCo 4.x mesh signed distance using an LRU-cached mocap MjModel."""
    if (
        len(probe_xyz) < 3
        or not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) for v in probe_xyz[:3])
        or isinstance(probe_radius_m, bool)
        or not isinstance(probe_radius_m, (int, float))
        or not math.isfinite(float(probe_radius_m))
        or float(probe_radius_m) <= 0.0
    ):
        return False, -1.0, "invalid_probe"

    px, py, pz = float(probe_xyz[0]), float(probe_xyz[1]), float(probe_xyz[2])
    radius = round(float(probe_radius_m), 6)

    try:
        import mujoco  # type: ignore
        import numpy as np
    except ImportError:
        sd_out = -box_signed_distance_inside(obstacle.bmin, obstacle.bmax, (px, py, pz))
        clearance = sd_out - radius
        return (clearance >= 0.0), round(clearance, 4), "aabb_fallback"

    model, data, gid_obs, gid_prb, fromto, entry_lock = _get_or_compile_mujoco_mesh_model(
        obstacle.mesh_sha256,
        obstacle.obj_path,
        radius,
        mujoco,
        np,
    )
    with entry_lock:
        data.mocap_pos[0][0] = px
        data.mocap_pos[0][1] = py
        data.mocap_pos[0][2] = pz
        mujoco.mj_kinematics(model, data)
        dist = float(mujoco.mj_geomDistance(model, data, gid_obs, gid_prb, 5.0, fromto))
    ok = dist >= 0.0
    tag = f"mujoco_{mujoco.__version__}_mesh_contact" if not ok else f"mujoco_{mujoco.__version__}_mesh_clear"
    return ok, round(dist, 4), tag


# ==============================================================================
# 4. UNIFIED LIVE MULTI-SENSOR WORLD MODEL
# ==============================================================================
class MultiSensorWorldModel:
    """Fuses any number of local & LAN sensors + live meshes + material/capacity physics."""

    def __init__(
        self,
        mesh_dir: Path,
        voxel_size_m: float = 0.04,
        sensor_fabric: SensorFabric | None = None,
    ):
        self.mesh_dir = Path(mesh_dir)
        self.sensors: dict[str, SensorNode] = {}
        self.observations: dict[str, FusedObservation] = {}
        self.parts: dict[str, PartSpec] = {}
        self.meshes: dict[str, LiveObstacleMesh] = {}
        self.mesh_builder = LiveVoxelMeshBuilder(voxel_size_m=voxel_size_m)
        self.semantics = SemanticWorldRegistry()
        self.sensor_fabric: SensorFabric = sensor_fabric if sensor_fabric is not None else SensorFabric()
        self.revision = 0
        self.head_sha256 = "0" * 64

    def _bump(self, event: str, payload: dict[str, Any]) -> str:
        self.revision += 1
        rec = {"rev": self.revision, "event": event, "prev": self.head_sha256, "payload": payload}
        self.head_sha256 = sha256_canonical(rec)
        return self.head_sha256

    def register_sensor(self, node: SensorNode) -> str:
        if node.last_seen_epoch == 0.0:
            node.last_seen_epoch = time.time()
        self.sensors[node.sensor_id] = node
        return self._bump("sensor.register", {"sensor_id": node.sensor_id, "kind": node.kind, "endpoint": node.endpoint})

    def register_part(self, part: PartSpec) -> str:
        self.parts[part.part_id] = part
        return self._bump("part.register", asdict(part))

    def fuse_entity_pose(
        self,
        *,
        sensor_id: str,
        entity_id: str,
        local_pos_m: Sequence[float],
        state: str,
        now: float | None = None,
    ) -> FusedObservation:
        """Inverse-variance weighted fusion across multiple local & networked sensors."""
        if sensor_id not in self.sensors:
            raise KeyError(f"Unregistered sensor '{sensor_id}'")
        sensor = self.sensors[sensor_id]
        t = time.time() if now is None else now
        sensor.last_seen_epoch = t
        sensor.frames_ingested += 1
        w_pos = sensor.transform_point_to_world(local_pos_m)
        var_new = sensor.pos_sigma_m ** 2

        prev = self.observations.get(entity_id)
        if prev is None or (t - prev.updated_at) > sensor.ttl_s:
            fused = FusedObservation(
                entity_id=entity_id,
                pos_m=tuple(round(v, 4) for v in w_pos),
                sigma_m=round(sensor.pos_sigma_m, 4),
                contributors=[sensor_id],
                state=state,
                updated_at=t,
            )
        else:
            var_old = max(1e-8, prev.sigma_m ** 2)
            w_old = 1.0 / var_old
            w_new = 1.0 / var_new
            w_tot = w_old + w_new
            pos_f = tuple(round((w_old * prev.pos_m[i] + w_new * w_pos[i]) / w_tot, 4) for i in range(3))
            sigma_f = round(math.sqrt(1.0 / w_tot), 4)
            contribs = sorted(set(prev.contributors) | {sensor_id})
            fused = FusedObservation(
                entity_id=entity_id,
                pos_m=pos_f,
                sigma_m=sigma_f,
                contributors=contribs,
                state=state,
                updated_at=t,
            )

        self.observations[entity_id] = fused
        self._bump("world.fuse", {"entity": entity_id, "sensor": sensor_id, "sigma_m": fused.sigma_m, "pos_m": list(fused.pos_m)})
        return fused

    def ingest_point_cloud(
        self,
        *,
        sensor_id: str,
        local_points: Sequence[Sequence[float]],
        mesh_id: str = "live_env_obstacles",
        now: float | None = None,
    ) -> LiveObstacleMesh | None:
        """Transform raw points from any local/LAN LiDAR or RGB-D camera into a live `.obj` collision mesh."""
        if sensor_id not in self.sensors:
            raise KeyError(f"Unregistered sensor '{sensor_id}'")
        sensor = self.sensors[sensor_id]
        sensor.last_seen_epoch = time.time() if now is None else now
        sensor.frames_ingested += 1
        world_pts = [sensor.transform_point_to_world(p) for p in local_points]
        self.mesh_builder.ingest_world_points(sensor_id, world_pts)
        mesh = self.mesh_builder.build_obj_mesh(mesh_id, self.mesh_dir)
        if mesh is not None:
            self.meshes[mesh_id] = mesh
            self._bump("world.mesh", {"mesh_id": mesh_id, "voxels": mesh.voxel_count, "faces": mesh.face_count, "sources": list(mesh.source_sensors)})
        return mesh

    def stale_sensors(self, now: float | None = None) -> list[str]:
        t = time.time() if now is None else now
        return sorted(sid for sid, s in self.sensors.items() if not s.is_fresh(t))

    def check_swept_path_against_live_meshes(
        self,
        waypoints: Sequence[Sequence[float]],
        *,
        tool_radius_m: float = 0.04,
        use_mujoco: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        """Check a swept trajectory against EVERY live sensor-reconstructed obstacle mesh."""
        if not self.meshes:
            return True, {"meshes_checked": 0, "min_clearance_m": None, "engine": "none"}
        min_clear = 999.0
        hit_mesh: str | None = None
        engine_used = "aabb"
        for idx in range(len(waypoints)):
            p0 = waypoints[idx]
            p1 = waypoints[min(idx + 1, len(waypoints) - 1)]
            samples = 8 if idx < len(waypoints) - 1 else 1
            for k in range(samples):
                u = k / max(1, samples - 1) if samples > 1 else 0.0
                p = ((1 - u) * p0[0] + u * p1[0], (1 - u) * p0[1] + u * p1[1], (1 - u) * p0[2] + u * p1[2])
                for mid, mesh in self.meshes.items():
                    # Fast AABB broadphase before invoking exact MuJoCo 4.x mesh contact
                    broad = -box_signed_distance_inside(mesh.bmin, mesh.bmax, p) - tool_radius_m
                    if broad < 0.08 and use_mujoco:
                        ok, dist, eng = verify_probe_against_mujoco_mesh(mesh, p, probe_radius_m=tool_radius_m)
                        engine_used = eng
                    else:
                        ok, dist = (broad >= 0.0), round(broad, 4)
                    if dist < min_clear:
                        min_clear = dist
                    if not ok:
                        hit_mesh = mid
                        return False, {
                            "meshes_checked": len(self.meshes),
                            "collided_mesh": hit_mesh,
                            "source_sensors": list(mesh.source_sensors),
                            "min_clearance_m": round(min_clear, 4),
                            "engine": engine_used,
                        }
        return True, {
            "meshes_checked": len(self.meshes),
            "collided_mesh": None,
            "min_clearance_m": round(min_clear, 4),
            "engine": engine_used,
        }

    def check_grasp_mechanics(
        self,
        actor_id: str,
        part_id: str,
        *,
        commanded_grip_force_n: float,
        bimanual: bool = False,
        coolant_wet: bool | None = None,
    ) -> MechanicsVerdict:
        if actor_id not in ROBOT_CAPACITIES:
            return MechanicsVerdict(False, (f"UNKNOWN_ACTOR: '{actor_id}'",), 0, 0, 0, 0, 0)
        if part_id not in self.parts:
            return MechanicsVerdict(False, (f"UNKNOWN_PART: '{part_id}'",), 0, 0, 0, 0, 0)
        return evaluate_mechanics(
            ROBOT_CAPACITIES[actor_id],
            self.parts[part_id],
            commanded_grip_force_n=commanded_grip_force_n,
            bimanual=bimanual,
            coolant_wet=coolant_wet,
        )

    def evaluate_end_effector_grasp(
        self,
        ee: EndEffectorConfig,
        intent: GraspIntent,
    ) -> GraspVerdict:
        """Evaluate a 6-family Universal End-Effector HAL grasp intent and record its verdict hash."""
        verdict = evaluate_grasp_intent(ee, intent)
        self._bump(
            "world.grasp_verdict",
            {
                "part_id": intent.part_id,
                "family": verdict.end_effector_family,
                "decision": verdict.decision,
                "verdict_sha256": verdict.verdict_sha256,
            },
        )
        return verdict

    def snapshot(self, now: float | None = None) -> dict[str, Any]:
        t = time.time() if now is None else now
        snap: dict[str, Any] = {
            "revision": self.revision,
            "head_sha256": self.head_sha256,
            "rust_kernel": {
                "active": rust_kernel_active(),
                "version": graft_core_version(),
                "last_mesh_engine": self.mesh_builder.last_engine,
            },
            "semantic_guard": {
                "objects_tracked": len(self.semantics.objects),
                "ratchet_events": len(self.semantics.ratchet_history),
                "head_sha256": self.semantics.head_sha256,
            },
            "sensors": {
                sid: {
                    "kind": s.kind,
                    "transport": s.transport,
                    "endpoint": s.endpoint,
                    "sigma_m": s.pos_sigma_m,
                    "fresh": s.is_fresh(t),
                    "frames_ingested": s.frames_ingested,
                }
                for sid, s in self.sensors.items()
            },
            "stale_sensors": self.stale_sensors(t),
            "observations": {k: asdict(v) for k, v in self.observations.items()},
            "live_meshes": {k: asdict(v) for k, v in self.meshes.items()},
            "known_parts": {
                pid: {
                    "material": p.material,
                    "mass_kg": p.mass_kg,
                    "crush_limit_n": MATERIAL_LIBRARY[p.material].max_grip_crush_n if p.material in MATERIAL_LIBRARY else None,
                    "yield_mpa": MATERIAL_LIBRARY[p.material].yield_strength_mpa if p.material in MATERIAL_LIBRARY else None,
                    "coolant_wet": p.coolant_wet,
                }
                for pid, p in self.parts.items()
            },
        }
        if self.sensor_fabric.list_sensors():
            snap["sensor_fabric"] = self.sensor_fabric.to_ai_context()
        return snap
