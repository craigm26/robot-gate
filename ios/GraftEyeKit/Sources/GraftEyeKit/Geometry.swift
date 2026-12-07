import Foundation

public struct Vec3: Equatable, Sendable {
    public var x, y, z: Double
    public init(_ x: Double, _ y: Double, _ z: Double) { self.x = x; self.y = y; self.z = z }
    public static let zero = Vec3(0, 0, 0)
    public static func + (a: Vec3, b: Vec3) -> Vec3 { Vec3(a.x + b.x, a.y + b.y, a.z + b.z) }
    public static func - (a: Vec3, b: Vec3) -> Vec3 { Vec3(a.x - b.x, a.y - b.y, a.z - b.z) }
    public static func * (a: Vec3, s: Double) -> Vec3 { Vec3(a.x * s, a.y * s, a.z * s) }
    public var length: Double { (x * x + y * y + z * z).squareRoot() }
    public var array: [Double] { [x, y, z] }
}

/// Pinhole intrinsics in pixels for an image of `width` x `height`.
public struct Intrinsics: Equatable, Sendable {
    public var fx, fy, cx, cy: Double
    public var width, height: Double

    public init(fx: Double, fy: Double, cx: Double, cy: Double, width: Double, height: Double) {
        self.fx = fx; self.fy = fy; self.cx = cx; self.cy = cy
        self.width = width; self.height = height
    }

    /// The same camera described at another resolution (e.g. 1920x1440 -> 256x192 depth).
    public func scaled(toWidth w: Double, height h: Double) -> Intrinsics {
        let sx = w / max(1, width), sy = h / max(1, height)
        return Intrinsics(fx: fx * sx, fy: fy * sy, cx: cx * sx, cy: cy * sy, width: w, height: h)
    }

    /// [fx, fy, cx, cy], the order the bridge stores.
    public var array: [Double] { [fx, fy, cx, cy] }

    /// A point at z-depth `depthM` under normalized image point (nx, ny), in ARKit camera
    /// space: x right, y UP, camera looking down -z. Image space has y down and z forward,
    /// so y and z flip. Getting this wrong mirrors every measurement vertically.
    public func unproject(nx: Double, ny: Double, depthM: Double) -> Vec3 {
        let u = nx * width, v = ny * height
        let xImg = (u - cx) / fx * depthM
        let yImg = (v - cy) / fy * depthM
        return Vec3(xImg, -yImg, -depthM)
    }
}

/// A rigid 4x4 transform stored column-major, the layout of simd_float4x4 and of
/// the bridge's `cameraPose4x4` (translation at indices 12, 13, 14).
public struct Pose: Equatable, Sendable {
    public var m: [Double]

    public init(columnMajor m: [Double]) {
        precondition(m.count == 16)
        self.m = m
    }

    public static let identity = Pose(columnMajor: [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1])

    public var translation: Vec3 { Vec3(m[12], m[13], m[14]) }

    public func apply(_ p: Vec3) -> Vec3 {
        Vec3(m[0] * p.x + m[4] * p.y + m[8] * p.z + m[12],
             m[1] * p.x + m[5] * p.y + m[9] * p.z + m[13],
             m[2] * p.x + m[6] * p.y + m[10] * p.z + m[14])
    }

    /// Inverse of a rigid transform (rotation transposed, translation rotated back).
    public var inverse: Pose {
        let t = translation
        let r00 = m[0], r10 = m[1], r20 = m[2]
        let r01 = m[4], r11 = m[5], r21 = m[6]
        let r02 = m[8], r12 = m[9], r22 = m[10]
        let tx = -(r00 * t.x + r10 * t.y + r20 * t.z)
        let ty = -(r01 * t.x + r11 * t.y + r21 * t.z)
        let tz = -(r02 * t.x + r12 * t.y + r22 * t.z)
        return Pose(columnMajor: [r00, r01, r02, 0,
                                  r10, r11, r12, 0,
                                  r20, r21, r22, 0,
                                  tx, ty, tz, 1])
    }

    /// Straight-line distance between two poses' origins, in millimetres.
    public func distanceMm(to other: Pose) -> Double {
        (translation - other.translation).length * 1000
    }
}
