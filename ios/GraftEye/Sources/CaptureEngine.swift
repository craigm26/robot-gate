import ARKit
import CoreImage
import GraftEyeKit
import UIKit

/// What the UI needs from the latest frame, about 10 times a second.
struct CaptureTick {
    var centerDepthMm: Int?
    var tracking: String
    var trackingReason: String?
    /// Measurement points projected into the view, nil when behind the camera.
    var projected: [CGPoint?]
}

/// Owns the ARSession. Every frame is handled on a private queue and released before the
/// delegate returns: holding ARFrames starves ARKit's buffer pool and freezes the camera.
/// Shared state is behind `lock`; callbacks arrive on the capture queue.
final class CaptureEngine: NSObject, ARSessionDelegate, @unchecked Sendable {
    let session = ARSession()
    static let orientation: UIInterfaceOrientation = .landscapeRight  // ARKit's native image orientation

    var onTick: ((CaptureTick) -> Void)?
    var onTap: ((Result<MeasuredPoint, TapError>) -> Void)?
    /// A frame ready to upload. Call `sendFinished()` when the request ends.
    var onPayload: ((IngestPayload) -> Void)?
    /// Tracking restarted with a new world origin; old measurement points are meaningless.
    var onReset: (() -> Void)?
    var onFailure: ((String) -> Void)?

    enum TapError: Error { case noDepth, noReading }

    private let queue = DispatchQueue(label: "ai.graftrobotics.eye.capture", qos: .userInitiated)
    private let ci = CIContext(options: [.useSoftwareRenderer: false])
    private let lock = NSLock()

    // Guarded by lock.
    private var streaming = false
    private var gate = SendGate(hz: 2)
    private var viewport = CGSize(width: 1, height: 1)
    private var pendingTaps: [CGPoint] = []
    private var anchors: [Vec3] = []
    private var lastTick: TimeInterval = 0
    private var _sessionId = UUID().uuidString

    let hasLiDAR = ARWorldTrackingConfiguration.supportsFrameSemantics(.sceneDepth)
    let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"

    var sessionId: String { lock.withLock { _sessionId } }

    override init() {
        super.init()
        session.delegate = self
        session.delegateQueue = queue
    }

    // MARK: Session control

    /// Starts (or restarts) tracking. A reset moves the world origin, so it gets a new
    /// session id and drops measurement anchors.
    func run(reset: Bool) {
        let config = ARWorldTrackingConfiguration()
        config.planeDetection = []
        if ARWorldTrackingConfiguration.supportsFrameSemantics(.smoothedSceneDepth) {
            config.frameSemantics.insert(.smoothedSceneDepth)
        } else if hasLiDAR {
            config.frameSemantics.insert(.sceneDepth)
        }
        if reset {
            lock.withLock {
                _sessionId = UUID().uuidString
                anchors = []
                pendingTaps = []
            }
        }
        session.run(config, options: reset ? [.resetTracking, .removeExistingAnchors] : [])
    }

    func pause() { session.pause() }

    func setStreaming(_ on: Bool, hz: Double) {
        lock.withLock {
            streaming = on
            gate.hz = hz
        }
    }

    func setRate(_ hz: Double) { lock.withLock { gate.hz = hz } }
    func sendFinished() { lock.withLock { gate.finished() } }
    func setViewport(_ size: CGSize) { lock.withLock { viewport = size } }
    func setAnchors(_ points: [Vec3]) { lock.withLock { anchors = points } }
    func tap(at point: CGPoint) { lock.withLock { pendingTaps.append(point) } }

    // MARK: ARSessionDelegate (capture queue)

    func session(_ session: ARSession, didUpdate frame: ARFrame) {
        let now = frame.timestamp
        let (wantTick, taps, wantSend, view, worldPoints, sid) = lock.withLock { () -> (Bool, [CGPoint], Bool, CGSize, [Vec3], String) in
            let tick = now - lastTick >= 0.1
            if tick { lastTick = now }
            let t = pendingTaps
            pendingTaps = []
            let send = streaming && onPayload != nil && gate.take(at: now)
            return (tick, t, send, viewport, anchors, _sessionId)
        }
        guard wantTick || !taps.isEmpty || wantSend else { return }

        let depthData = frame.smoothedSceneDepth ?? frame.sceneDepth
        let grid = (wantTick || !taps.isEmpty || wantSend) ? depthData.flatMap(Self.grid(from:)) : nil
        let camera = frame.camera
        let pose = Pose(columnMajor: Self.columns(camera.transform))
        let k = camera.intrinsics
        let imageSize = camera.imageResolution
        let fullK = Intrinsics(fx: Double(k.columns.0.x), fy: Double(k.columns.1.y),
                               cx: Double(k.columns.2.x), cy: Double(k.columns.2.y),
                               width: Double(imageSize.width), height: Double(imageSize.height))

        if !taps.isEmpty {
            // View point -> normalized view -> normalized image (sensor orientation).
            let toImage = frame.displayTransform(for: Self.orientation, viewportSize: view).inverted()
            for p in taps {
                let nv = CGPoint(x: p.x / max(1, view.width), y: p.y / max(1, view.height))
                let ni = nv.applying(toImage)
                guard let grid else { onTap?(.failure(.noDepth)); continue }
                let dk = fullK.scaled(toWidth: Double(grid.width), height: Double(grid.height))
                if let mp = MeasuredPoint.resolve(nx: Double(ni.x), ny: Double(ni.y), depth: grid,
                                                  depthIntrinsics: dk, cameraToWorld: pose) {
                    onTap?(.success(mp))
                } else {
                    onTap?(.failure(.noReading))
                }
            }
        }

        if wantTick {
            let center = grid?.sample(x: 0.5, y: 0.5, boxWidth: 0.04, boxHeight: 0.04)
            let worldToCam = pose.inverse
            let projected: [CGPoint?] = worldPoints.map { w in
                guard worldToCam.apply(w).z < -0.01 else { return nil }  // behind the camera
                return camera.projectPoint(SIMD3<Float>(Float(w.x), Float(w.y), Float(w.z)),
                                           orientation: Self.orientation, viewportSize: view)
            }
            let (state, reason) = Self.describe(camera.trackingState)
            onTick?(CaptureTick(centerDepthMm: center.map { Int($0.medianMm.rounded()) },
                                tracking: state, trackingReason: reason, projected: projected))
        }

        if wantSend {
            guard let jpeg = encodeJPEG(frame.capturedImage, width: 640) else {
                sendFinished()
                return
            }
            let payload = IngestPayload(jpeg: jpeg.data, rgbWidth: jpeg.width, rgbHeight: jpeg.height,
                                        intrinsics: fullK, cameraToWorld: pose, depth: grid,
                                        deviceName: UIDevice.current.model + " (Graft Eye)",
                                        sessionId: sid, trackingState: Self.describe(camera.trackingState).0,
                                        appVersion: appVersion)
            onPayload?(payload)
        }
    }

    func sessionInterruptionEnded(_ session: ARSession) {
        // After an interruption (call, app switch) the world origin may have moved.
        run(reset: true)
        onReset?()
    }

    func session(_ session: ARSession, didFailWithError error: Error) {
        onFailure?(error.localizedDescription)
    }

    // MARK: Helpers

    private func encodeJPEG(_ buffer: CVPixelBuffer, width: Int) -> (data: Data, width: Int, height: Int)? {
        let image = CIImage(cvPixelBuffer: buffer)
        let scale = CGFloat(width) / max(1, image.extent.width)
        let scaled = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let w = Int(scaled.extent.width.rounded()), h = Int(scaled.extent.height.rounded())
        guard let space = CGColorSpace(name: CGColorSpace.sRGB),
              let data = ci.jpegRepresentation(of: scaled, colorSpace: space,
                                               options: [kCGImageDestinationLossyCompressionQuality as CIImageRepresentationOption: 0.75])
        else { return nil }
        return (data, w, h)
    }

    static func grid(from depth: ARDepthData) -> DepthGrid? {
        let map = depth.depthMap
        CVPixelBufferLockBaseAddress(map, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(map, .readOnly) }
        let w = CVPixelBufferGetWidth(map), h = CVPixelBufferGetHeight(map)
        let stride = CVPixelBufferGetBytesPerRow(map) / MemoryLayout<Float32>.stride
        guard w > 0, h > 0, let base = CVPixelBufferGetBaseAddress(map)?.assumingMemoryBound(to: Float32.self) else { return nil }
        var metres = [Float](repeating: 0, count: w * h)
        for y in 0..<h { for x in 0..<w { metres[y * w + x] = base[y * stride + x] } }

        var conf: [UInt8]?
        if let cm = depth.confidenceMap {
            CVPixelBufferLockBaseAddress(cm, .readOnly)
            defer { CVPixelBufferUnlockBaseAddress(cm, .readOnly) }
            if CVPixelBufferGetWidth(cm) == w, CVPixelBufferGetHeight(cm) == h,
               let cb = CVPixelBufferGetBaseAddress(cm)?.assumingMemoryBound(to: UInt8.self) {
                let row = CVPixelBufferGetBytesPerRow(cm)
                var c = [UInt8](repeating: 0, count: w * h)
                for y in 0..<h { for x in 0..<w { c[y * w + x] = cb[y * row + x] } }
                conf = c
            }
        }
        return DepthGrid(width: w, height: h, metres: metres, confidence: conf)
    }

    static func columns(_ t: simd_float4x4) -> [Double] {
        [t.columns.0, t.columns.1, t.columns.2, t.columns.3].flatMap { [Double($0.x), Double($0.y), Double($0.z), Double($0.w)] }
    }

    static func describe(_ s: ARCamera.TrackingState) -> (String, String?) {
        switch s {
        case .normal: return ("normal", nil)
        case .notAvailable: return ("notAvailable", "Tracking not available")
        case .limited(let r):
            switch r {
            case .initializing: return ("limited", "Starting up: move the phone slowly")
            case .excessiveMotion: return ("limited", "Moving too fast")
            case .insufficientFeatures: return ("limited", "Too little detail in view")
            case .relocalizing: return ("limited", "Finding its place again")
            @unknown default: return ("limited", "Tracking limited")
            }
        }
    }
}
