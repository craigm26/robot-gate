# OAK-D Lite depth sidecar

A small loopback HTTP server that keeps one OAK-D Lite pipeline open and gives the Graft Robotics Workbench a colour picture, a depth picture aligned to it, and distance measurements for scene marks.

Depth here comes from passive stereo. The OAK-D Lite has no IR projector, so plain walls, shiny parts and anything closer than about 0.35 m often have no depth at all. Treat every number as an estimate for information. The Workbench never turns these numbers into gate bounds or keep-out zones, and they carry no PL/SIL credit.

## What it needs

- An OAK-D Lite on a USB3 port.
- Python with `depthai` 2.x (tested with 2.33), `numpy` and `opencv-python`. On the robot Pi these are in `~/venvs/be-rec`.

Only one process can open the camera at a time. Stop anything else that uses the OAK-D before starting this.

## Run it

```bash
~/venvs/be-rec/bin/python oakd_depth.py --host 127.0.0.1 --port 8787 --rotate 0 --fps 10
```

Flags:

- `--host`, `--port`: where to listen. Keep it on 127.0.0.1.
- `--rotate 0|90|180|270`: clockwise rotation for a camera mounted on its side or upside down. It is applied to colour and depth together, and the intrinsics are rotated to match, so marks and measurements stay in the picture's own coordinates.
- `--fps`: camera frame rate (10 by default; about 9 to 10 fps on a Raspberry Pi 5).
- `--mxid`: open one specific device.

As a systemd user service:

```bash
cp oakd-depth.service ~/.config/systemd/user/
# edit ExecStart if your venv or plugin path differs
systemctl --user daemon-reload
systemctl --user enable --now oakd-depth
curl -s http://127.0.0.1:8787/health
```

If the camera is unplugged or not found, the server keeps answering and retries the device every 2 to 30 seconds. `/health` then returns 503 with the reason.

## Endpoints

| Request | Returns |
| --- | --- |
| `GET /health` | device name, mxid, USB speed, fps, chip temperature, intrinsics for the served picture, rotation, depth valid %. 503 when not streaming. |
| `GET /frame.jpg` | latest colour frame (640 x 360, or 360 x 640 when rotated 90 or 270). Header `X-Snapshot-Id` names the pair. |
| `GET /depth.png` | depth in millimetres as a 16-bit PNG, aligned to the colour frame. 0 means no depth. |
| `GET /depth_vis.jpg` | depth as a colormap: blue near, red far (3 m by default, `?max_mm=`), black for no depth. |
| `GET /pair` | JSON with one snapshot id, one timestamp, the colour JPEG and the depth colormap (base64). `?vis=0` skips the colormap, `?pin=1` keeps the pair for 2 hours. |
| `POST /pin` | `{"snapshot": "s123"}` keeps that pair for 2 hours. The Workbench does this when you freeze the picture, so marks are measured against the depth of the frozen frame. |
| `POST /measure` | `{"kind": "box", "x", "y", "w", "h"}` or `{"kind": "point", "x", "y"}`, normalized 0..1 picture coordinates, plus an optional `"snapshot"`. |

All three image endpoints also take `?snapshot=<id>`. The last 48 pairs handed out are kept, plus up to 24 pinned ones.

`/measure` returns the median depth over valid pixels in the box (a point uses a 13 x 13 pixel window), the share of valid pixels, the 10th to 90th percentile spread, the centre of the region in the camera frame in metres (x right, y down, z forward), and for a box the approximate real width and height at that depth. When fewer than 5% of the pixels have depth, `median_m` is `null` and `reason` says why.

```json
{"kind": "box", "valid_pct": 44.9, "median_m": 0.549, "center_cam_m": [-0.015, 0.007, 0.549],
 "size_m": [0.143, 0.081], "spread_mm": [443, 2684], "snapshot": "s1499", "source": "oakd-lite"}
```

The intrinsics are read from the device calibration for CAM_A at 640 x 360 (`getCameraIntrinsics`), which is the colour preview the depth is aligned to.

## How the Workbench uses it

`scripts/workbench-mcp.mjs` reads `GRAFT_DEPTH_URL` (default `http://127.0.0.1:8787`). The camera card prefers this sidecar when `/health` answers within 500 ms and falls back to the USB webcam served by `robot-gate serve` on :8785. Marks saved on an OAK-D frame get a `depth` record, and `get_scene_marks` reports the distances and can return the depth colormap.
