from __future__ import annotations

import json

from robot_gate.cli import main as cli_main
from robot_gate.device_discovery import (
    discover_environment_devices,
    evaluate_audio_signal,
    evaluate_video_signal,
    evaluate_wifi_motion_signal,
)


def test_discover_environment_devices_and_cli_json(capsys) -> None:
    res = discover_environment_devices(
        include_local=True,
        include_lan=True,
        configured_devices=[
            {
                "device_id": "shop_wifi_ap_csi",
                "modality": "wifi_sensing",
                "transport": "lan_http",
                "endpoint": "http://192.168.1.50:9102/csi",
                "robot_benefit": "Passive Wi-Fi CSI human motion mapping behind Haas enclosure",
            }
        ],
    )
    assert res["discovered_count"] >= 1
    assert any(d["device_id"] == "shop_wifi_ap_csi" for d in res["devices"])

    assert cli_main(["devices", "scan", "--local-only", "--json"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert "devices" in cli_out and "by_modality" in cli_out


def test_wifi_signal_human_movement_triggers_slow_and_hold() -> None:
    # Steady Wi-Fi signal -> clear
    d_clear = evaluate_wifi_motion_signal(sensor_id="wifi_ap_01", rssi_dbm_samples=[-54.0, -54.2, -53.9, -54.1])
    assert d_clear.action == "nominal" and d_clear.speed_scale == 1.0 and not d_clear.human_detected

    # High variance disturbance at 2.0m -> throttle to 30%
    d_slow = evaluate_wifi_motion_signal(
        sensor_id="wifi_ap_01",
        rssi_dbm_samples=[-48.0, -55.0, -45.0, -56.0, -47.0],
        estimated_distance_m=2.0,
    )
    assert d_slow.action == "slow_30pct" and d_slow.speed_scale == 0.30 and d_slow.human_detected

    # Human steps within 0.9m of robot cell -> immediate HOLD!
    d_hold = evaluate_wifi_motion_signal(
        sensor_id="wifi_ap_01",
        rssi_dbm_samples=[-38.0, -47.0, -36.0, -46.0],
        estimated_distance_m=0.9,
    )
    assert d_hold.action == "hold_safe_stop" and d_hold.speed_scale == 0.0 and "WIFI_HUMAN_PROXIMITY_HOLD" in d_hold.reason


def test_audio_and_webcam_ambient_signals() -> None:
    # Voice STOP from shop PC mic -> immediate software hold
    a_stop = evaluate_audio_signal(sensor_id="bench_mic_01", db_spl=78.0, chatter_score=0.1, transcript="Hey robot STOP now")
    assert a_stop.action == "hold_safe_stop" and "AUDIO_VOICE_STOP" in a_stop.reason

    # CNC spindle tool chatter anomaly -> pause & inspect
    a_chat = evaluate_audio_signal(sensor_id="haas_mic_01", db_spl=96.0, chatter_score=0.88)
    assert a_chat.action == "hold_safe_stop" and "AUDIO_CNC_ANOMALY_HOLD" in a_chat.reason

    # Overhead RTSP webcam spots human stepping inside 1.0m -> HOLD
    v_hold = evaluate_video_signal(sensor_id="rtsp_aisle_cam", human_count=1, nearest_human_m=0.95)
    assert v_hold.action == "hold_safe_stop" and "VIDEO_HUMAN_IN_CELL" in v_hold.reason

    # Webcam sees unexpected object on bench -> throttle & rescan live mesh
    v_obj = evaluate_video_signal(sensor_id="rtsp_aisle_cam", human_count=0, unplanned_objects=["coffee_mug"])
    assert v_obj.action == "slow_30pct" and "VIDEO_UNPLANNED_OBJECT" in v_obj.reason
