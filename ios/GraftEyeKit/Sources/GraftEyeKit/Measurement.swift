import Foundation

/// A tapped point resolved to a place in ARKit world space (metres, y up, gravity aligned).
public struct MeasuredPoint: Equatable, Sendable {
    public var world: Vec3
    public var sample: DepthSample
    /// Normalized image point the tap landed on (sensor orientation, 0...1).
    public var image: (x: Double, y: Double)

    public init(world: Vec3, sample: DepthSample, image: (x: Double, y: Double)) {
        self.world = world
        self.sample = sample
        self.image = image
    }

    public static func == (a: MeasuredPoint, b: MeasuredPoint) -> Bool {
        a.world == b.world && a.sample == b.sample && a.image.x == b.image.x && a.image.y == b.image.y
    }

    /// Resolves a tap: sample depth under it, unproject, move into world space.
    /// Returns nil when the LiDAR has no usable reading there.
    public static func resolve(nx: Double, ny: Double, depth: DepthGrid,
                               depthIntrinsics: Intrinsics, cameraToWorld: Pose,
                               box: Double = 0.03) -> MeasuredPoint? {
        guard let s = depth.sample(x: nx, y: ny, boxWidth: box, boxHeight: box) else { return nil }
        let cam = depthIntrinsics.unproject(nx: nx, ny: ny, depthM: s.medianM)
        return MeasuredPoint(world: cameraToWorld.apply(cam), sample: s, image: (nx, ny))
    }
}

public enum MeasurementQuality: String, Sendable, Codable {
    /// Both points read cleanly and sit where iPhone LiDAR does well.
    case good
    /// Usable, but read the reasons before trusting the last few millimetres.
    case check
}

/// Distance between two world points, split into the parts a bench cares about.
public struct GapMeasurement: Equatable, Sendable {
    public var a: MeasuredPoint
    public var b: MeasuredPoint

    public init(a: MeasuredPoint, b: MeasuredPoint) {
        self.a = a
        self.b = b
    }

    public var delta: Vec3 { b.world - a.world }
    public var distanceMm: Double { delta.length * 1000 }
    /// Up/down part (world y is opposite gravity). Positive means B is higher.
    public var verticalMm: Double { delta.y * 1000 }
    /// Part along the floor plane.
    public var horizontalMm: Double { (delta.x * delta.x + delta.z * delta.z).squareRoot() * 1000 }

    /// LiDAR is weakest very close, far away, on edges (wide spread inside the sample box)
    /// and on dark or shiny surfaces (low confidence). We say which, rather than invent a ± figure.
    public var concerns: [String] {
        var out: [String] = []
        for (name, p) in [("A", a), ("B", b)] {
            let d = p.sample.medianMm
            if d < 250 { out.append("\(name) is closer than 25 cm") }
            if d > 4000 { out.append("\(name) is farther than 4 m") }
            if p.sample.validFraction < 0.6 { out.append("\(name) has gaps in the depth") }
            if p.sample.highConfidenceFraction < 0.5 { out.append("\(name) is low confidence (dark, shiny or thin?)") }
            if p.sample.spreadMm > max(20, d * 0.03) { out.append("\(name) sits on an edge") }
        }
        return out
    }

    public var quality: MeasurementQuality { concerns.isEmpty ? .good : .check }
}

/// Formats millimetres the way a bench reads them: "412 mm" or "1.24 m".
public func formatLength(mm: Double) -> String {
    let v = abs(mm)
    if v >= 1000 { return String(format: "%.2f m", mm / 1000) }
    return String(format: "%.0f mm", mm)
}
