import Foundation
import XCTest
@testable import GraftEyeKit

final class PairingTests: XCTestCase {
    func testBridgeQRLink() throws {
        let link = "graft-lidar://pair?url=http%3A%2F%2F192.168.68.98%3A8788&token=abc_DEF-123"
        let ep = try Pairing.parse(link).get()
        XCTAssertEqual(ep.baseURL.absoluteString, "http://192.168.68.98:8788")
        XCTAssertEqual(ep.token, "abc_DEF-123")
        XCTAssertEqual(ep.url("/v1/ingest/rgbd").absoluteString, "http://192.168.68.98:8788/v1/ingest/rgbd")
    }

    func testSafariLinkKeepsPortDropsPath() throws {
        let ep = try Pairing.parse("https://10.0.0.5:8789/?token=tok123").get()
        XCTAssertEqual(ep.baseURL.absoluteString, "https://10.0.0.5:8789")
        XCTAssertEqual(ep.token, "tok123")
    }

    func testRoundTripThroughPairingLink() throws {
        let ep = BridgeEndpoint(baseURL: URL(string: "http://robot.local:8788")!, token: "t+k/=")
        XCTAssertEqual(try Pairing.parse(ep.pairingLink).get(), ep)
    }

    func testBareHostWithTypedToken() throws {
        let ep = try Pairing.parse("robot.local:8788", requireToken: false).get()
        XCTAssertEqual(ep.baseURL.absoluteString, "http://robot.local:8788")
        XCTAssertEqual(ep.token, "")
    }

    func testRejections() {
        XCTAssertEqual(Pairing.parse("  ").failure, .empty)
        XCTAssertEqual(Pairing.parse("http://robot.local:8788").failure, .missingToken)
        XCTAssertEqual(Pairing.parse("graft-lidar://pair?token=x").failure, .missingURL)
        XCTAssertEqual(Pairing.parse("graft-lidar://pair?url=ftp%3A%2F%2Fx&token=y").failure, .invalidURL("ftp://x"))
        if case .unsupported = Pairing.parse("WIFI:S:home;P:secret;;").failure {} else { XCTFail("wifi QR accepted") }
    }
}

final class DepthGridTests: XCTestCase {
    func testMetresToMillimetresAndInvalids() {
        let g = DepthGrid(width: 4, height: 1, metres: [1.2345, .nan, 0.01, 70])
        XCTAssertEqual(g.millimetres, [1235, 0, 0, 0])
    }

    func testLittleEndianBytes() {
        let g = DepthGrid(width: 2, height: 1, millimetres: [0x0102, 1000])
        XCTAssertEqual([UInt8](g.littleEndianData()), [0x02, 0x01, 0xE8, 0x03])
    }

    func testMedianIgnoresHolesAndLowConfidence() {
        // 10x10, everything 1000 mm except a ring of junk that must not move the median.
        var mm = [UInt16](repeating: 1000, count: 100)
        var conf = [UInt8](repeating: 2, count: 100)
        mm[44] = 0            // hole
        mm[45] = 9000         // out of range
        mm[54] = 3000; conf[54] = 0  // low confidence
        let g = DepthGrid(width: 10, height: 10, millimetres: mm, confidence: conf)
        let s = g.sample(x: 0.5, y: 0.5, boxWidth: 0.4, boxHeight: 0.4)!
        XCTAssertEqual(s.medianMm, 1000)
        XCTAssertEqual(s.spreadMm, 0)
        XCTAssertEqual(s.validFraction, 13.0 / 16.0, accuracy: 1e-9)
    }

    /// Same box arithmetic as the bridge's measureDepthRegion (floor/ceil, clamps).
    func testBoxMatchesBridgeArithmetic() {
        // 256x192 grid where value = column index + 100, so the median names the columns used.
        var mm = [UInt16](repeating: 0, count: 256 * 192)
        for y in 0..<192 { for x in 0..<256 { mm[y * 256 + x] = UInt16(100 + x) } }
        let g = DepthGrid(width: 256, height: 192, millimetres: mm)
        // bridge: x0 = floor((0.5-0.02)*256)=122, x1 = ceil((0.5+0.02)*256)=134 -> cols 122..133
        let s = g.sample(x: 0.5, y: 0.5)!
        XCTAssertEqual(s.minMm, 222)
        XCTAssertEqual(s.maxMm, 233)
        XCTAssertEqual(s.medianMm, 227.5)
    }

    func testEdgeOfImageClamps() {
        let g = DepthGrid(width: 8, height: 8, millimetres: [UInt16](repeating: 500, count: 64))
        XCTAssertNotNil(g.sample(x: 1.0, y: 1.0))
        XCTAssertNotNil(g.sample(x: -3, y: 9))
        XCTAssertNil(g.sample(x: .nan, y: 0.5))
    }

    func testEmptyRegionIsNil() {
        let g = DepthGrid(width: 4, height: 4, millimetres: [UInt16](repeating: 0, count: 16))
        XCTAssertNil(g.sample(x: 0.5, y: 0.5))
    }
}

final class GeometryTests: XCTestCase {
    let k = Intrinsics(fx: 1000, fy: 1000, cx: 960, cy: 720, width: 1920, height: 1440)

    func testCentreUnprojectsStraightAhead() {
        let p = k.unproject(nx: 0.5, ny: 0.5, depthM: 2)
        XCTAssertEqual(p, Vec3(0, 0, -2))
    }

    /// Image y grows downward; ARKit camera y grows upward. A point low in the image is BELOW the camera.
    func testLowerInImageIsLowerInCameraSpace() {
        let p = k.unproject(nx: 0.5, ny: 0.75, depthM: 1)   // v = 1080, 360 px below centre
        XCTAssertEqual(p.y, -0.36, accuracy: 1e-12)
        XCTAssertEqual(p.z, -1)
        let r = k.unproject(nx: 0.75, ny: 0.5, depthM: 1)   // right in image is +x
        XCTAssertEqual(r.x, 0.48, accuracy: 1e-12)
    }

    func testScalingKeepsRays() {
        let d = k.scaled(toWidth: 256, height: 192)
        XCTAssertEqual(d.fx, 1000 * 256 / 1920, accuracy: 1e-9)
        XCTAssertEqual(d.cy, 96, accuracy: 1e-9)
        let a = k.unproject(nx: 0.3, ny: 0.8, depthM: 1.5)
        let b = d.unproject(nx: 0.3, ny: 0.8, depthM: 1.5)
        XCTAssertEqual((a - b).length, 0, accuracy: 1e-12)
    }

    func testPoseApplyAndInverse() {
        // 90° about world y, then translate (1, 2, 3).
        let pose = Pose(columnMajor: [0, 0, -1, 0,  0, 1, 0, 0,  1, 0, 0, 0,  1, 2, 3, 1])
        let p = Vec3(0.5, -0.25, 2)
        let w = pose.apply(p)
        XCTAssertEqual(w, Vec3(3, 1.75, 2.5))
        let back = pose.inverse.apply(w)
        XCTAssertEqual((back - p).length, 0, accuracy: 1e-12)
        XCTAssertEqual(Pose.identity.distanceMm(to: pose), (1.0 + 4 + 9).squareRoot() * 1000, accuracy: 1e-9)
    }
}

final class MeasurementTests: XCTestCase {
    /// A flat wall 1 m in front of a level camera. Two taps 0.2 of the image apart vertically
    /// must come out as a vertical gap of depth * 0.2 * height / fy, B lower than A.
    func testVerticalGapOnAWall() throws {
        let depthK = Intrinsics(fx: 200, fy: 200, cx: 128, cy: 96, width: 256, height: 192)
        let grid = DepthGrid(width: 256, height: 192, millimetres: [UInt16](repeating: 1000, count: 256 * 192),
                             confidence: [UInt8](repeating: 2, count: 256 * 192))
        let a = try XCTUnwrap(MeasuredPoint.resolve(nx: 0.5, ny: 0.4, depth: grid, depthIntrinsics: depthK, cameraToWorld: .identity))
        let b = try XCTUnwrap(MeasuredPoint.resolve(nx: 0.5, ny: 0.6, depth: grid, depthIntrinsics: depthK, cameraToWorld: .identity))
        let m = GapMeasurement(a: a, b: b)
        let expected = 1000 * (0.2 * 192) / 200   // 192 mm
        XCTAssertEqual(m.distanceMm, expected, accuracy: 1e-6)
        XCTAssertEqual(m.verticalMm, -expected, accuracy: 1e-6)
        XCTAssertEqual(m.horizontalMm, 0, accuracy: 1e-6)
        XCTAssertEqual(m.quality, .good)
    }

    /// Moving the phone between taps must not change the answer: points live in world space.
    func testCameraMotionBetweenTaps() throws {
        let k = Intrinsics(fx: 200, fy: 200, cx: 128, cy: 96, width: 256, height: 192)
        let flat = DepthGrid(width: 256, height: 192, millimetres: [UInt16](repeating: 1000, count: 256 * 192))
        let a = try XCTUnwrap(MeasuredPoint.resolve(nx: 0.5, ny: 0.5, depth: flat, depthIntrinsics: k, cameraToWorld: .identity))
        // Step 0.3 m right; the same wall point is now 0.3 m left of centre: nx = 0.5 - 0.3*200/256.
        let moved = Pose(columnMajor: [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0.3, 0, 0, 1])
        let b = try XCTUnwrap(MeasuredPoint.resolve(nx: 0.5 - 0.3 * 200 / 256, ny: 0.5, depth: flat, depthIntrinsics: k, cameraToWorld: moved))
        XCTAssertEqual(GapMeasurement(a: a, b: b).distanceMm, 0, accuracy: 1e-6)
    }

    func testConcernsNameTheProblem() throws {
        let k = Intrinsics(fx: 200, fy: 200, cx: 128, cy: 96, width: 256, height: 192)
        let close = DepthGrid(width: 256, height: 192, millimetres: [UInt16](repeating: 150, count: 256 * 192),
                              confidence: [UInt8](repeating: 1, count: 256 * 192))
        let a = try XCTUnwrap(MeasuredPoint.resolve(nx: 0.4, ny: 0.5, depth: close, depthIntrinsics: k, cameraToWorld: .identity))
        let b = try XCTUnwrap(MeasuredPoint.resolve(nx: 0.6, ny: 0.5, depth: close, depthIntrinsics: k, cameraToWorld: .identity))
        let m = GapMeasurement(a: a, b: b)
        XCTAssertEqual(m.quality, .check)
        XCTAssertTrue(m.concerns.contains("A is closer than 25 cm"))
        XCTAssertTrue(m.concerns.contains { $0.hasPrefix("B is low confidence") })
    }

    func testFormat() {
        XCTAssertEqual(formatLength(mm: 412.4), "412 mm")
        XCTAssertEqual(formatLength(mm: 1240), "1.24 m")
        XCTAssertEqual(formatLength(mm: -38), "-38 mm")
    }
}

final class WireTests: XCTestCase {
    func testIngestPayloadFieldsTheBridgeReads() throws {
        let k = Intrinsics(fx: 1400, fy: 1400, cx: 960, cy: 720, width: 1920, height: 1440)
        let depth = DepthGrid(width: 2, height: 1, millimetres: [1000, 1001], confidence: [2, 1])
        let p = IngestPayload(jpeg: Data(repeating: 0xFF, count: 80), rgbWidth: 640, rgbHeight: 480,
                              intrinsics: k, cameraToWorld: .identity, depth: depth, deviceName: "iPhone",
                              sessionId: "s1", trackingState: "normal", appVersion: "0.2.0",
                              date: Date(timeIntervalSince1970: 0))
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: p.jsonData()) as? [String: Any])
        for key in ["rgbBase64", "rgbWidth", "rgbHeight", "intrinsics", "cameraPose4x4", "deviceName",
                    "hasLidar", "tsUtc", "depthMmBase64", "depthWidth", "depthHeight", "confidenceBase64",
                    "sessionId", "trackingState"] {
            XCTAssertNotNil(obj[key], key)
        }
        let intr = try XCTUnwrap(obj["intrinsics"] as? [Double])
        XCTAssertEqual(intr[0], 1400.0 / 3, accuracy: 1e-9)
        XCTAssertEqual(intr[2], 320, accuracy: 1e-9)
        XCTAssertEqual(obj["depthMmBase64"] as? String, Data([0xE8, 0x03, 0xE9, 0x03]).base64EncodedString())
        XCTAssertEqual(obj["tsUtc"] as? String, "1970-01-01T00:00:00.000Z")
    }

    func testRgbOnlyPayloadOmitsDepth() throws {
        let k = Intrinsics(fx: 1, fy: 1, cx: 1, cy: 1, width: 2, height: 2)
        let p = IngestPayload(jpeg: Data(count: 80), rgbWidth: 2, rgbHeight: 2, intrinsics: k,
                              cameraToWorld: .identity, depth: nil, deviceName: "x", sessionId: "s",
                              trackingState: "limited", appVersion: "0")
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: p.jsonData()) as? [String: Any])
        XCTAssertEqual(obj["hasLidar"] as? Bool, false)
        XCTAssertNil(obj["depthMmBase64"])
    }

    func testSendGate() {
        var g = SendGate(hz: 2)
        XCTAssertTrue(g.take(at: 10.0))
        XCTAssertFalse(g.take(at: 10.9))   // still in flight
        g.finished()
        XCTAssertFalse(g.take(at: 10.4))   // too soon
        XCTAssertTrue(g.take(at: 10.5))
        g.hz = 1000
        XCTAssertEqual(g.minInterval, 0.1, accuracy: 1e-12)  // capped at 10 Hz
    }
}

extension Result {
    var failure: Failure? { if case .failure(let e) = self { return e }; return nil }
}
