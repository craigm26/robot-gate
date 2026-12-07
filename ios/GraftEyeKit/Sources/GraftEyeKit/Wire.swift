import Foundation

/// Body of `POST /v1/ingest/rgbd` on `scripts/lidar-sensor-bridge.mjs` (schema graft.lidar_sensor/0.1).
/// Field names are the bridge's; change both sides together.
public struct IngestPayload: Encodable, Sendable {
    public var rgbBase64: String
    public var rgbWidth: Int
    public var rgbHeight: Int
    /// [fx, fy, cx, cy] scaled to the JPEG's size.
    public var intrinsics: [Double]
    /// Camera-to-world, column-major.
    public var cameraPose4x4: [Double]
    public var deviceName: String
    public var hasLidar: Bool
    public var tsUtc: String
    public var depthMmBase64: String?
    public var depthWidth: Int?
    public var depthHeight: Int?
    public var confidenceBase64: String?
    /// New for each ARKit run. A new run moves the world origin, so the bridge re-anchors
    /// the stand instead of reporting the jump as the stand being bumped.
    public var sessionId: String
    /// ARKit tracking: "normal", "limited" or "notAvailable". Stand drift is only meaningful when normal.
    public var trackingState: String
    public var appVersion: String

    public init(jpeg: Data, rgbWidth: Int, rgbHeight: Int, intrinsics: Intrinsics,
                cameraToWorld: Pose, depth: DepthGrid?, deviceName: String,
                sessionId: String, trackingState: String, appVersion: String, date: Date = Date()) {
        self.rgbBase64 = jpeg.base64EncodedString()
        self.rgbWidth = rgbWidth
        self.rgbHeight = rgbHeight
        self.intrinsics = intrinsics.scaled(toWidth: Double(rgbWidth), height: Double(rgbHeight)).array
        self.cameraPose4x4 = cameraToWorld.m
        self.deviceName = deviceName
        self.hasLidar = depth != nil
        self.tsUtc = IngestPayload.iso.string(from: date)
        self.depthMmBase64 = depth?.littleEndianData().base64EncodedString()
        self.depthWidth = depth?.width
        self.depthHeight = depth?.height
        self.confidenceBase64 = depth?.confidenceData()?.base64EncodedString()
        self.sessionId = sessionId
        self.trackingState = trackingState
        self.appVersion = appVersion
    }

    public func jsonData() throws -> Data { try JSONEncoder().encode(self) }

    nonisolated(unsafe) static let iso: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
}

/// Reply to an accepted frame.
public struct IngestReply: Decodable, Sendable {
    public var ok: Bool
    public var hasLidar: Bool?
    public var standMovedMm: Double?
    public var standStable: Bool?
    public var fps: Double?
}

/// Subset of `GET /health` the phone shows after pairing.
public struct BridgeHealth: Decodable, Sendable {
    public var ok: Bool
    public var schema: String?
    public var connected: Bool?
    public var standMovedMm: Double?
}

/// Body of `POST /v1/measurements`: a measurement the person made on the phone,
/// kept by the bridge so the Workbench and Claude can read it. Information only.
public struct MeasurementReport: Encodable, Sendable {
    public var label: String
    public var distanceMm: Double
    public var verticalMm: Double
    public var horizontalMm: Double
    public var quality: MeasurementQuality
    public var concerns: [String]
    /// World points in metres (ARKit world: y up, origin where this session started).
    public var aWorldM: [Double]
    public var bWorldM: [Double]
    /// Normalized image points in the frames the phone streams, so the bench can draw them.
    public var aImage: [Double]
    public var bImage: [Double]
    public var aDepthMm: Double
    public var bDepthMm: Double
    public var sessionId: String
    public var tsUtc: String

    public init(_ m: GapMeasurement, label: String, sessionId: String, date: Date = Date()) {
        func r1(_ v: Double) -> Double { (v * 10).rounded() / 10 }
        func r4(_ v: Double) -> Double { (v * 10000).rounded() / 10000 }
        self.label = String(label.prefix(80))
        self.distanceMm = r1(m.distanceMm)
        self.verticalMm = r1(m.verticalMm)
        self.horizontalMm = r1(m.horizontalMm)
        self.quality = m.quality
        self.concerns = m.concerns
        self.aWorldM = m.a.world.array.map(r4)
        self.bWorldM = m.b.world.array.map(r4)
        self.aImage = [r4(m.a.image.x), r4(m.a.image.y)]
        self.bImage = [r4(m.b.image.x), r4(m.b.image.y)]
        self.aDepthMm = r1(m.a.sample.medianMm)
        self.bDepthMm = r1(m.b.sample.medianMm)
        self.sessionId = sessionId
        self.tsUtc = IngestPayload.iso.string(from: date)
    }

    public func jsonData() throws -> Data { try JSONEncoder().encode(self) }
}

/// Decides when the next frame goes out: at most `hz`, never two in flight.
public struct SendGate: Sendable {
    public var hz: Double
    public private(set) var lastSent: Double = -.infinity
    public private(set) var inFlight = false

    public init(hz: Double) { self.hz = hz }

    public var minInterval: Double { 1 / min(10, max(0.2, hz)) }

    /// Call with the frame timestamp (seconds). True means send this frame now.
    public mutating func take(at t: Double) -> Bool {
        guard !inFlight, t - lastSent >= minInterval else { return false }
        lastSent = t
        inFlight = true
        return true
    }

    public mutating func finished() { inFlight = false }
}
