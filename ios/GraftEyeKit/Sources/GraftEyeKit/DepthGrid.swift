import Foundation

/// One LiDAR depth frame in the bridge's wire format: whole millimetres, row-major,
/// 0 for "no reading", with ARKit's per-pixel confidence (0 low, 1 medium, 2 high).
public struct DepthGrid: Equatable, Sendable {
    public let width: Int
    public let height: Int
    public var millimetres: [UInt16]
    public var confidence: [UInt8]?

    /// Readings outside this range are stored as 0. Matches the bridge's sampling window.
    public static let validRangeMm: ClosedRange<UInt16> = 51...7999

    public init(width: Int, height: Int, millimetres: [UInt16], confidence: [UInt8]? = nil) {
        precondition(width > 0 && height > 0 && millimetres.count == width * height)
        precondition(confidence == nil || confidence!.count == width * height)
        self.width = width
        self.height = height
        self.millimetres = millimetres
        self.confidence = confidence
    }

    /// Converts ARKit's Float32 metres. Non-finite, <= 5 cm or >= 65 m become 0.
    public init(width: Int, height: Int, metres: [Float], confidence: [UInt8]? = nil) {
        precondition(metres.count == width * height)
        let mm = metres.map { m -> UInt16 in
            guard m.isFinite, m > 0.05, m < 65 else { return 0 }
            return UInt16(min(65535, (m * 1000).rounded()))
        }
        self.init(width: width, height: height, millimetres: mm, confidence: confidence)
    }

    /// uint16 little-endian, as `POST /v1/ingest/rgbd` expects in depthMmBase64.
    public func littleEndianData() -> Data {
        var bytes = [UInt8](repeating: 0, count: millimetres.count * 2)
        for (i, v) in millimetres.enumerated() {
            bytes[i * 2] = UInt8(v & 0xff)
            bytes[i * 2 + 1] = UInt8(v >> 8)
        }
        let out = Data(bytes)
        return out
    }

    public func confidenceData() -> Data? {
        confidence.map { Data($0) }
    }

    /// Median depth in a box centred on normalized image point (nx, ny), the same way the
    /// bridge's `measureDepthRegion` does, so phone and bench agree on a number.
    /// - Parameters:
    ///   - boxWidth/boxHeight: box size as a fraction of the image (clamped 0.01...0.5).
    ///   - minConfidence: ignore pixels below this ARKit confidence (bridge uses 1).
    public func sample(x nx: Double, y ny: Double,
                       boxWidth: Double = 0.04, boxHeight: Double = 0.04,
                       minConfidence: UInt8 = 1) -> DepthSample? {
        guard nx.isFinite, ny.isFinite else { return nil }
        let cx = min(max(nx, 0), 1), cy = min(max(ny, 0), 1)
        let bw = min(max(boxWidth, 0.01), 0.5), bh = min(max(boxHeight, 0.01), 0.5)
        let x0 = clampInt(Int(((cx - bw / 2) * Double(width)).rounded(.down)), 0, width - 1)
        let x1 = clampInt(Int(((cx + bw / 2) * Double(width)).rounded(.up)), x0 + 1, width)
        let y0 = clampInt(Int(((cy - bh / 2) * Double(height)).rounded(.down)), 0, height - 1)
        let y1 = clampInt(Int(((cy + bh / 2) * Double(height)).rounded(.up)), y0 + 1, height)

        var vals: [UInt16] = []
        var total = 0
        var highConfidence = 0
        for py in y0..<y1 {
            for px in x0..<x1 {
                total += 1
                let i = py * width + px
                let d = millimetres[i]
                let conf = confidence?[i] ?? 2
                if DepthGrid.validRangeMm.contains(d) && conf >= minConfidence {
                    vals.append(d)
                    if conf >= 2 { highConfidence += 1 }
                }
            }
        }
        guard !vals.isEmpty else { return nil }
        vals.sort()
        let mid = vals.count / 2
        let median = vals.count % 2 == 1
            ? Double(vals[mid])
            : (Double(vals[mid - 1]) + Double(vals[mid])) / 2
        return DepthSample(
            medianMm: median,
            minMm: Double(vals.first!),
            maxMm: Double(vals.last!),
            validFraction: Double(vals.count) / Double(max(1, total)),
            highConfidenceFraction: Double(highConfidence) / Double(vals.count)
        )
    }
}

public struct DepthSample: Equatable, Sendable {
    public var medianMm: Double
    public var minMm: Double
    public var maxMm: Double
    /// Share of pixels in the box that had a usable reading.
    public var validFraction: Double
    /// Share of the usable readings ARKit marked high confidence.
    public var highConfidenceFraction: Double

    public var medianM: Double { medianMm / 1000 }
    public var spreadMm: Double { maxMm - minMm }
}

@inline(__always)
func clampInt(_ v: Int, _ lo: Int, _ hi: Int) -> Int { max(lo, min(hi, v)) }
