# Graft Eye (iOS)

Graft Eye turns an iPhone into another camera for a Graft Robotics bench. On a LiDAR iPhone (12 Pro and later Pro models) it also sends depth and measures distances.

- **Stream to the bench.** Put the phone on a stand beside the robot. It sends a camera picture, LiDAR depth, the camera's intrinsics and its own position to `scripts/lidar-sensor-bridge.mjs` on the bench computer. The Workbench shows it as the `side` camera.
- **Measure.** Tap two points. Graft Eye gives the distance, split into up/down and across, and says when a reading is weak (too close, too far, on an edge, dark or shiny). Points stay on the real spot while you move the phone. You can send a measurement to the bench with a label.
- **Stand watch.** If the phone moves more than 15 mm from where it started, the phone and the Workbench both show it. "Reset here" accepts the new position.

Graft Eye is information only. It gives no PL or SIL credit, never moves the robot, and never replaces a hardwired ISO 13850 emergency stop or guarding. A measurement is not a gate bound.

## Pair a phone with a bench

On the bench computer, from this repository:

```sh
node scripts/lidar-sensor-bridge.mjs --workspace /path/to/cell --port 8788
```

It prints a QR code (needs `qrencode` or the Python `qrcode` package; otherwise it prints the address and token). In Graft Eye, tap the QR button and point the camera at it. You can also type the address and token, or open the `graft-lidar://pair?...` link on the phone.

The phone and the bench computer must be on the same network. If the bridge picks the wrong address, pass `--url-host 192.168.x.y`.

Mount the phone in landscape with the charging port on the right. That is the camera's native orientation, so the bench sees the picture upright.

## Build it yourself

You need a Mac with Xcode 16 or later and [XcodeGen](https://github.com/yonaskolb/XcodeGen). A free Apple ID is enough to run it on your own phone.

```sh
cd ios/GraftEye
xcodegen generate
open GraftEye.xcodeproj
```

In Xcode, pick your team under Signing & Capabilities (and change the bundle ID if Xcode asks), then run on the phone.

## Layout

| Path | What it is |
| --- | --- |
| `GraftEyeKit/` | SwiftPM package with no Apple-only imports: pairing links, depth encoding and sampling, camera geometry, measurements, the bridge's wire format. `swift test` runs on Linux and macOS. |
| `GraftEye/` | The SwiftUI + ARKit app. `CaptureEngine` handles ARKit frames on a private queue and never keeps them; `AppModel` holds pairing, streaming and measuring state. |

The wire format is `graft.lidar_sensor/0.1`. Field names live in `GraftEyeKit/Sources/GraftEyeKit/Wire.swift` and in the bridge; change both together. `scripts/lidar-sensor-bridge.test.mjs` checks that the bridge and GraftEyeKit pick the same depth for the same pixels.

## Checks

```sh
(cd ios/GraftEyeKit && swift test)
node --test scripts/lidar-sensor-bridge.test.mjs
```
