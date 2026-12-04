"""Ambient & Networked Device Discovery + Multimodal Signal Fusion (Wi-Fi, Audio, Video, LiDAR).

Enables an LLM to safely discover authorized local and LAN devices that improve a robot's
situational awareness and eliminate blind-spot failures:
  - Wi-Fi RSSI / CSI nodes (passive human movement & proximity sensing around corners)
  - USB & networked IP/RTSP/ONVIF webcams (visual occupancy, human count, door verification)
  - Local & networked microphones (CNC spindle chatter detection, pneumatic leaks, voice STOP)
  - Networked 3D LiDARs / depth sensors (live .obj obstacle meshes in MuJoCo 4.0)
  - Serial / CAN robot actuator buses (/dev/ttyACM*, /dev/ttyUSB*, socketcan)

All ambient signals feed deterministic Envelope 0.2 proximity / hold rules and RFC 8785 JCS
audit receipts — never silently bypassing operator consent or hardware ISO 13850 E-stops.
"""

from __future__ import annotations

import glob
import math
import os
import shutil
import statistics
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .bounded_bridge import sha256_canonical


@dataclass(frozen=True)
class DiscoveredDevice:
    device_id: str
    modality: str        # wifi_sensing | video_webcam | audio_mic | lidar_3d | serial_bus | lan_host
    transport: str       # local_v4l2 | local_alsa | local_wifi | local_serial | mdns_lan | lan_neighbor
    endpoint: str
    robot_benefit: str
    suggested_role: str
    requires_operator_consent: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


def _scan_local_webcams() -> list[DiscoveredDevice]:
    devices: list[DiscoveredDevice] = []
    for path in sorted(glob.glob("/dev/video*")):
        name = Path(path).name
        # Read V4L2 sysfs name when available to skip metadata/codec nodes
        sys_name_p = Path(f"/sys/class/video4linux/{name}/name")
        label = sys_name_p.read_text(encoding="utf-8", errors="ignore").strip() if sys_name_p.exists() else name
        low = label.lower()
        if any(skip in low for skip in ("isp", "codec", "hevc", "pisp", "bcm2835")):
            continue
        devices.append(
            DiscoveredDevice(
                device_id=f"cam_{name}",
                modality="video_webcam",
                transport="local_v4l2",
                endpoint=path,
                robot_benefit="Visual bench occupancy, part verification, and human-in-aisle detection.",
                suggested_role="overhead_or_cell_camera",
                metadata={"driver_label": label},
            )
        )
    return devices


def _scan_local_audio() -> list[DiscoveredDevice]:
    devices: list[DiscoveredDevice] = []
    cards_p = Path("/proc/asound/cards")
    if cards_p.exists():
        text = cards_p.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            if "]: " in line:
                card_id = line.split()[0].strip()
                desc = line.split("]: ", 1)[1].strip()
                if "hdmi" in desc.lower():
                    continue
                devices.append(
                    DiscoveredDevice(
                        device_id=f"audio_card_{card_id}",
                        modality="audio_mic",
                        transport="local_alsa",
                        endpoint=f"alsa:hw:{card_id},0",
                        robot_benefit="Acoustic CNC tool-chatter detection, stall whine, and operator voice STOP cue.",
                        suggested_role="shop_acoustic_monitor",
                        metadata={"card_description": desc},
                    )
                )
    return devices


def _scan_local_wifi_sensing() -> list[DiscoveredDevice]:
    devices: list[DiscoveredDevice] = []
    wl_p = Path("/proc/net/wireless")
    if wl_p.exists():
        lines = wl_p.read_text(encoding="utf-8", errors="ignore").splitlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            iface = iface.strip()
            cols = rest.split()
            link_q = cols[1].rstrip(".") if len(cols) > 1 else "?"
            level_dbm = cols[2].rstrip(".") if len(cols) > 2 else "?"
            devices.append(
                DiscoveredDevice(
                    device_id=f"wifi_{iface}",
                    modality="wifi_sensing",
                    transport="local_wifi",
                    endpoint=f"wifi://{iface}",
                    robot_benefit="Passive Wi-Fi RSSI/CSI human movement & blind-corner proximity sensing for Envelope 0.2 speed throttling.",
                    suggested_role="human_proximity_wifi_guard",
                    metadata={"interface": iface, "link_quality": link_q, "signal_dbm": level_dbm},
                )
            )
    return devices


def _resolve_serial_by_id(dev_path: str) -> str:
    """Resolve /dev/ttyACM* or /dev/ttyUSB* to a stable /dev/serial/by-id/* symlink when present."""
    by_id_dir = Path("/dev/serial/by-id")
    if not by_id_dir.is_dir():
        return dev_path
    try:
        target = Path(dev_path).resolve()
        for link in sorted(by_id_dir.iterdir()):
            try:
                if link.resolve() == target:
                    return str(link)
            except OSError:
                continue
    except OSError:
        pass
    return dev_path


def _scan_local_serial_buses() -> list[DiscoveredDevice]:
    devices: list[DiscoveredDevice] = []
    for pat in ("/dev/ttyACM*", "/dev/ttyUSB*"):
        for path in sorted(glob.glob(pat)):
            name = Path(path).name
            stable_endpoint = _resolve_serial_by_id(path)
            meta: dict[str, Any] = {}
            if stable_endpoint != path:
                meta["kernel_device"] = path
            devices.append(
                DiscoveredDevice(
                    device_id=f"serial_{name}",
                    modality="serial_bus",
                    transport="local_serial",
                    endpoint=stable_endpoint,
                    robot_benefit="Direct actuator telemetry (Feetech/Dynamixel servos, F/T bridges, or USB LiDAR).",
                    suggested_role="actuator_or_lidar_serial",
                    metadata=meta,
                )
            )
    return devices


def _scan_lan_mdns_and_neighbors(timeout_s: float = 1.5) -> list[DiscoveredDevice]:
    devices: list[DiscoveredDevice] = []
    seen_endpoints: set[str] = set()

    # 1. Optional mDNS zero-conf discovery (avahi-browse) for cameras, sensors, ROS/Graft nodes
    if shutil.which("avahi-browse"):
        for svc, modality, benefit in (
            ("_graft-sensor._tcp", "lidar_3d", "Graft LAN sensor node (LiDAR/RGB-D point clouds -> live MuJoCo 4.0 mesh)."),
            ("_rtsp._tcp", "video_webcam", "Networked RTSP IP camera for multi-angle shop visibility & human tracking."),
            ("_onvif._tcp", "video_webcam", "Networked ONVIF security/shop camera for aisle & door monitoring."),
        ):
            try:
                out = subprocess.check_output(
                    ["avahi-browse", "-t", "-r", "-p", svc],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=timeout_s,
                )
                for line in out.splitlines():
                    if not line.startswith("="):
                        continue
                    parts = line.split(";")
                    if len(parts) >= 9:
                        inst, host, ip, port = parts[3], parts[6], parts[7], parts[8]
                        ep = f"{ip}:{port}"
                        if ep in seen_endpoints:
                            continue
                        seen_endpoints.add(ep)
                        devices.append(
                            DiscoveredDevice(
                                device_id=f"mdns_{inst.replace(' ', '_').lower()}",
                                modality=modality,
                                transport="mdns_lan",
                                endpoint=ep,
                                robot_benefit=benefit,
                                suggested_role=svc,
                                metadata={"hostname": host, "service": svc},
                            )
                        )
            except Exception:
                continue

    # 2. Local ARP table (passive read of already-known LAN peers — zero intrusive port scanning!)
    arp_p = Path("/proc/net/arp")
    if arp_p.exists():
        for line in arp_p.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 6:
                ip, flags, mac, dev = cols[0], cols[2], cols[3], cols[5]
                if flags == "0x0" or mac == "00:00:00:00:00:00":
                    continue
                if ip in seen_endpoints:
                    continue
                seen_endpoints.add(ip)
                devices.append(
                    DiscoveredDevice(
                        device_id=f"lan_peer_{ip.replace('.', '_')}",
                        modality="lan_host",
                        transport="lan_neighbor",
                        endpoint=f"http://{ip}:9100",
                        robot_benefit="Active LAN device/PC candidate — can stream LiDAR, webcam, audio, or Wi-Fi CSI to POST /sensors/ingest.",
                        suggested_role="candidate_edge_sensor_node",
                        metadata={"ip": ip, "mac": mac, "interface": dev},
                    )
                )
    return devices


def discover_environment_devices(
    *,
    include_local: bool = True,
    include_lan: bool = True,
    configured_devices: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Discover local and LAN-connected devices that can assist the robot's World Model."""
    found: list[DiscoveredDevice] = []
    if include_local:
        found.extend(_scan_local_webcams())
        found.extend(_scan_local_audio())
        found.extend(_scan_local_wifi_sensing())
        found.extend(_scan_local_serial_buses())
    if include_lan:
        found.extend(_scan_lan_mdns_and_neighbors())
    for cfg in configured_devices:
        found.append(
            DiscoveredDevice(
                device_id=str(cfg["device_id"]),
                modality=str(cfg.get("modality", "lidar_3d")),
                transport=str(cfg.get("transport", "lan_http")),
                endpoint=str(cfg["endpoint"]),
                robot_benefit=str(cfg.get("robot_benefit", "Operator-registered shop sensor")),
                suggested_role=str(cfg.get("suggested_role", "external_sensor")),
                requires_operator_consent=False,
                metadata=dict(cfg.get("metadata", {})),
            )
        )

    by_modality: dict[str, int] = {}
    for d in found:
        by_modality[d.modality] = by_modality.get(d.modality, 0) + 1

    return {
        "discovered_count": len(found),
        "by_modality": by_modality,
        "devices": [asdict(d) for d in found],
        "privacy_and_consent_policy": (
            "Passive local/mDNS/ARP discovery only (zero intrusive scanning). "
            "Operator approval is required before attaching any external camera, microphone, or Wi-Fi node."
        ),
    }


# ==============================================================================
# MULTIMODAL AMBIENT SIGNAL FUSION (WI-FI MOTION, AUDIO ANOMALY, WEBCAM PRESENCE)
# ==============================================================================
@dataclass(frozen=True)
class AmbientSafetyDirective:
    sensor_id: str
    modality: str
    action: str               # nominal | slow_30pct | hold_safe_stop
    speed_scale: float
    human_detected: bool
    estimated_human_distance_m: float | None
    reason: str
    sha256: str


def evaluate_wifi_motion_signal(
    *,
    sensor_id: str,
    rssi_dbm_samples: Sequence[float],
    estimated_distance_m: float | None = None,
    variance_motion_threshold: float = 2.5,
    hold_distance_m: float = 1.2,
    slow_distance_m: float = 2.8,
) -> AmbientSafetyDirective:
    """Detect human movement from Wi-Fi RSSI/CSI signal variance and emit Envelope 0.2 proximity action."""
    samples = [float(v) for v in rssi_dbm_samples]
    if len(samples) < 2:
        var = 0.0
        mean_dbm = samples[0] if samples else -90.0
    else:
        var = statistics.pvariance(samples)
        mean_dbm = statistics.mean(samples)

    motion_detected = var >= variance_motion_threshold
    # Rough log-distance attenuation estimate if explicit CSI range wasn't supplied
    if estimated_distance_m is None and motion_detected:
        # Typical indoor 2.4/5 GHz reference: -40 dBm @ 1 m, n=2.5
        estimated_distance_m = round(10.0 ** ((-40.0 - mean_dbm) / 25.0), 2)

    if motion_detected and estimated_distance_m is not None and estimated_distance_m <= hold_distance_m:
        action, spd = "hold_safe_stop", 0.0
        reason = f"WIFI_HUMAN_PROXIMITY_HOLD: Wi-Fi variance={var:.2f} dB^2, human ~{estimated_distance_m:.2f}m <= {hold_distance_m}m"
    elif motion_detected and (estimated_distance_m is None or estimated_distance_m <= slow_distance_m):
        action, spd = "slow_30pct", 0.30
        d_txt = f"{estimated_distance_m:.2f}m" if estimated_distance_m is not None else "near zone"
        reason = f"WIFI_HUMAN_MOTION_SLOW: Wi-Fi variance={var:.2f} dB^2, human at {d_txt} -> cap speed 30%"
    else:
        action, spd = "nominal", 1.0
        reason = f"WIFI_CLEAR: variance={var:.2f} dB^2 below motion threshold {variance_motion_threshold}"

    payload = {
        "sensor_id": sensor_id,
        "modality": "wifi_sensing",
        "variance_db2": round(var, 3),
        "mean_dbm": round(mean_dbm, 2),
        "estimated_distance_m": estimated_distance_m,
        "action": action,
    }
    return AmbientSafetyDirective(
        sensor_id=sensor_id,
        modality="wifi_sensing",
        action=action,
        speed_scale=spd,
        human_detected=motion_detected,
        estimated_human_distance_m=estimated_distance_m,
        reason=reason,
        sha256=sha256_canonical(payload),
    )


def evaluate_audio_signal(
    *,
    sensor_id: str,
    db_spl: float,
    chatter_score: float = 0.0,
    transcript: str = "",
) -> AmbientSafetyDirective:
    """Process shop audio from any local/networked microphone (voice STOP or CNC spindle chatter)."""
    low = (transcript or "").lower()
    stop_cue = any(w in low for w in ("stop", "halt", "freeze", "e-stop", "estop", "abort"))
    if stop_cue:
        action, spd = "hold_safe_stop", 0.0
        reason = f"AUDIO_VOICE_STOP: operator cue detected ('{transcript.strip()}') -> software hold (pair w/ hardware E-stop)"
    elif chatter_score >= 0.75 or db_spl >= 102.0:
        action, spd = "hold_safe_stop", 0.0
        reason = f"AUDIO_CNC_ANOMALY_HOLD: chatter_score={chatter_score:.2f}, spl={db_spl:.1f} dB -> pause feed & inspect tool"
    elif chatter_score >= 0.45:
        action, spd = "slow_30pct", 0.30
        reason = f"AUDIO_ELEVATED_VIBRATION: chatter_score={chatter_score:.2f} -> slow speed 30%"
    else:
        action, spd = "nominal", 1.0
        reason = f"AUDIO_NOMINAL: spl={db_spl:.1f} dB, chatter={chatter_score:.2f}"

    payload = {
        "sensor_id": sensor_id,
        "modality": "audio_mic",
        "db_spl": round(db_spl, 1),
        "chatter_score": round(chatter_score, 3),
        "stop_cue": stop_cue,
        "action": action,
    }
    return AmbientSafetyDirective(
        sensor_id=sensor_id,
        modality="audio_mic",
        action=action,
        speed_scale=spd,
        human_detected=stop_cue,
        estimated_human_distance_m=None,
        reason=reason,
        sha256=sha256_canonical(payload),
    )


def evaluate_video_signal(
    *,
    sensor_id: str,
    human_count: int = 0,
    nearest_human_m: float | None = None,
    unplanned_objects: Sequence[str] = (),
    hold_distance_m: float = 1.2,
    slow_distance_m: float = 2.5,
) -> AmbientSafetyDirective:
    """Process visual detections from any USB/RTSP/ONVIF shop webcam into Envelope 0.2 proximity rules."""
    if human_count > 0 and nearest_human_m is not None and nearest_human_m <= hold_distance_m:
        action, spd = "hold_safe_stop", 0.0
        reason = f"VIDEO_HUMAN_IN_CELL: {human_count} person(s), nearest {nearest_human_m:.2f}m <= {hold_distance_m}m -> HOLD"
    elif human_count > 0 and (nearest_human_m is None or nearest_human_m <= slow_distance_m):
        action, spd = "slow_30pct", 0.30
        reason = f"VIDEO_HUMAN_NEARBY: {human_count} person(s) observed by {sensor_id} -> throttle speed 30%"
    elif unplanned_objects:
        action, spd = "slow_30pct", 0.30
        reason = f"VIDEO_UNPLANNED_OBJECT: {list(unplanned_objects)} spotted by {sensor_id} -> rescan live mesh"
    else:
        action, spd = "nominal", 1.0
        reason = f"VIDEO_CLEAR: 0 humans in workcell ({sensor_id})"

    payload = {
        "sensor_id": sensor_id,
        "modality": "video_webcam",
        "human_count": human_count,
        "nearest_human_m": nearest_human_m,
        "unplanned_objects": list(unplanned_objects),
        "action": action,
    }
    return AmbientSafetyDirective(
        sensor_id=sensor_id,
        modality="video_webcam",
        action=action,
        speed_scale=spd,
        human_detected=(human_count > 0),
        estimated_human_distance_m=nearest_human_m,
        reason=reason,
        sha256=sha256_canonical(payload),
    )


__all__ = [
    "AmbientSafetyDirective",
    "DiscoveredDevice",
    "discover_environment_devices",
    "evaluate_audio_signal",
    "evaluate_video_signal",
    "evaluate_wifi_motion_signal",
]
