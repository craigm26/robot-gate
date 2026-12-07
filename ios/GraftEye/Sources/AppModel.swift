import Foundation
import GraftEyeKit
import Security
import SwiftUI
import UIKit

@MainActor
final class AppModel: ObservableObject {
    // Pairing
    @Published private(set) var endpoint: BridgeEndpoint?
    @Published var benchSchema: String?

    // Streaming
    @Published private(set) var streaming = false
    @Published var hz: Double = UserDefaults.standard.object(forKey: Keys.hz) as? Double ?? 2 {
        didSet {
            UserDefaults.standard.set(hz, forKey: Keys.hz)
            engine.setRate(effectiveHz)
        }
    }
    @Published private(set) var link: LinkState = .idle
    @Published private(set) var framesSent = 0
    @Published private(set) var rttMs: Int?
    @Published private(set) var standMovedMm: Double = 0
    @Published private(set) var thermal: ProcessInfo.ThermalState = ProcessInfo.processInfo.thermalState

    // Live frame
    @Published private(set) var centerDepthMm: Int?
    @Published private(set) var tracking = "limited"
    @Published private(set) var trackingReason: String? = "Starting up"
    @Published private(set) var projected: [CGPoint?] = []

    // Measuring
    @Published var measuring = false
    @Published private(set) var pointA: MeasuredPoint?
    @Published private(set) var measurement: GapMeasurement?
    @Published var notice: String?
    @Published private(set) var sentMeasurement = false

    enum LinkState: Equatable {
        case idle, live, unreachable(String), rejected
    }

    enum Keys {
        static let url = "graft_eye.bridge_url"
        static let hz = "graft_eye.hz"
        static let keychainService = "ai.graftrobotics.eye.token"
    }

    let engine = CaptureEngine()
    var hasLiDAR: Bool { engine.hasLiDAR }
    static let standAlarmMm = 15.0

    private let http: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 3
        c.timeoutIntervalForResource = 6
        c.waitsForConnectivity = false
        return URLSession(configuration: c)
    }()
    private var thermalObserver: NSObjectProtocol?

    init() {
        if let s = UserDefaults.standard.string(forKey: Keys.url), let u = URL(string: s) {
            endpoint = BridgeEndpoint(baseURL: u, token: Keychain.read(Keys.keychainService) ?? "")
        }
        engine.onTick = { [weak self] tick in Task { @MainActor in self?.apply(tick) } }
        engine.onTap = { [weak self] result in Task { @MainActor in self?.handleTap(result) } }
        engine.onPayload = { [weak self] payload in Task { @MainActor in self?.upload(payload) } }
        engine.onReset = { [weak self] in Task { @MainActor in self?.clearMeasurement(note: "Tracking restarted, so the points were cleared.") } }
        engine.onFailure = { [weak self] msg in Task { @MainActor in self?.notice = "Camera: \(msg)" } }
        thermalObserver = NotificationCenter.default.addObserver(
            forName: ProcessInfo.thermalStateDidChangeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.thermalChanged() }
        }
    }

    // MARK: Pairing

    @discardableResult
    func pair(with text: String, typedToken: String? = nil) -> String? {
        let requireToken = (typedToken ?? "").isEmpty
        switch Pairing.parse(text, requireToken: requireToken) {
        case .failure(let e):
            return e.message
        case .success(var ep):
            if let t = typedToken?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty, ep.token.isEmpty {
                ep.token = t
            }
            setEndpoint(ep)
            return nil
        }
    }

    func handleOpenURL(_ url: URL) {
        if let err = pair(with: url.absoluteString) { notice = err } else { notice = "Paired with \(endpoint?.baseURL.host ?? "bench")." }
    }

    func forgetBench() {
        stopStreaming()
        endpoint = nil
        benchSchema = nil
        link = .idle
        UserDefaults.standard.removeObject(forKey: Keys.url)
        Keychain.delete(Keys.keychainService)
    }

    private func setEndpoint(_ ep: BridgeEndpoint) {
        endpoint = ep
        link = .idle
        framesSent = 0
        UserDefaults.standard.set(ep.baseURL.absoluteString, forKey: Keys.url)
        Keychain.write(ep.token, service: Keys.keychainService)
        Task { await checkHealth() }
    }

    func checkHealth() async {
        guard let ep = endpoint else { return }
        do {
            let (data, resp) = try await http.data(from: ep.url("/health"))
            guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
            let h = try JSONDecoder().decode(BridgeHealth.self, from: data)
            benchSchema = h.schema
            if link != .live { link = .idle }
        } catch {
            link = .unreachable(Self.describe(error))
        }
    }

    // MARK: Streaming

    var effectiveHz: Double {
        switch thermal {
        case .serious: return min(hz, 1)
        default: return hz
        }
    }

    func toggleStreaming() { streaming ? stopStreaming() : startStreaming() }

    func startStreaming() {
        guard endpoint != nil else { notice = "Pair with a bench first."; return }
        guard thermal != .critical else { notice = "The phone is too hot to stream. Let it cool, out of direct light."; return }
        streaming = true
        link = .idle
        UIApplication.shared.isIdleTimerDisabled = true
        engine.setStreaming(true, hz: effectiveHz)
    }

    func stopStreaming() {
        streaming = false
        UIApplication.shared.isIdleTimerDisabled = false
        engine.setStreaming(false, hz: effectiveHz)
    }

    private func upload(_ payload: IngestPayload) {
        guard let ep = endpoint, streaming else { engine.sendFinished(); return }
        var req = URLRequest(url: ep.url("/v1/ingest/rgbd"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(ep.token, forHTTPHeaderField: "X-Graft-Sensor-Token")
        let started = Date()
        let request = req
        Task.detached(priority: .utility) { [http, engine] in
            defer { engine.sendFinished() }
            do {
                var req = request
                req.httpBody = try payload.jsonData()
                let (data, resp) = try await http.data(for: req)
                let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                let reply = try? JSONDecoder().decode(IngestReply.self, from: data)
                let rtt = Int(Date().timeIntervalSince(started) * 1000)
                await MainActor.run { [weak self] in self?.uploadFinished(code: code, reply: reply, rtt: rtt) }
            } catch {
                await MainActor.run { [weak self] in self?.link = .unreachable(Self.describe(error)) }
            }
        }
    }

    private func uploadFinished(code: Int, reply: IngestReply?, rtt: Int) {
        switch code {
        case 200:
            framesSent += 1
            rttMs = rtt
            link = .live
            if let m = reply?.standMovedMm { standMovedMm = m }
        case 401:
            link = .rejected
            stopStreaming()
        default:
            link = .unreachable("The bench answered HTTP \(code)")
        }
    }

    /// Tell the bench the phone's current spot is the new resting position.
    func reanchor() {
        guard let ep = endpoint else { return }
        var req = URLRequest(url: ep.url("/v1/reanchor"))
        req.httpMethod = "POST"
        req.setValue(ep.token, forHTTPHeaderField: "X-Graft-Sensor-Token")
        Task {
            let code = ((try? await http.data(for: req))?.1 as? HTTPURLResponse)?.statusCode
            if code == 200 { standMovedMm = 0; notice = "Stand position reset on the bench." }
            else { notice = "Could not reset the stand position (\(code.map(String.init) ?? "no answer"))." }
        }
    }

    private func thermalChanged() {
        thermal = ProcessInfo.processInfo.thermalState
        engine.setRate(effectiveHz)
        if thermal == .critical && streaming {
            stopStreaming()
            notice = "Streaming stopped: the phone is too hot."
        }
    }

    // MARK: Live frame

    private func apply(_ t: CaptureTick) {
        centerDepthMm = t.centerDepthMm
        tracking = t.tracking
        trackingReason = t.trackingReason
        projected = t.projected
    }

    // MARK: Measuring

    func tap(at point: CGPoint) {
        guard measuring else { return }
        guard hasLiDAR else { notice = "This phone has no LiDAR, so it can't measure."; return }
        if measurement != nil { clearMeasurement(note: nil) }
        engine.tap(at: point)
    }

    private func handleTap(_ result: Result<MeasuredPoint, CaptureEngine.TapError>) {
        switch result {
        case .failure(.noDepth):
            notice = "No depth yet. Hold still a moment."
        case .failure(.noReading):
            notice = "No LiDAR reading there. Try a spot with more texture, under 4 m away."
        case .success(let p):
            notice = nil
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            if let a = pointA {
                measurement = GapMeasurement(a: a, b: p)
                sentMeasurement = false
                engine.setAnchors([a.world, p.world])
            } else {
                pointA = p
                engine.setAnchors([p.world])
            }
        }
    }

    func clearMeasurement(note: String?) {
        pointA = nil
        measurement = nil
        projected = []
        sentMeasurement = false
        engine.setAnchors([])
        if let note { notice = note }
    }

    func sendMeasurement(label: String) {
        guard let ep = endpoint, let m = measurement else { return }
        let report = MeasurementReport(m, label: label.isEmpty ? "phone measurement" : label, sessionId: engine.sessionId)
        var req = URLRequest(url: ep.url("/v1/measurements"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(ep.token, forHTTPHeaderField: "X-Graft-Sensor-Token")
        req.httpBody = try? report.jsonData()
        Task {
            let code = ((try? await http.data(for: req))?.1 as? HTTPURLResponse)?.statusCode
            if code == 200 { sentMeasurement = true; notice = "Sent to the bench." }
            else if code == 404 { notice = "This bench's bridge is too old to take measurements. Update robot-gate." }
            else { notice = "Could not send (\(code.map(String.init) ?? "no answer"))." }
        }
    }

    // MARK: Text for the UI

    var statusLine: String {
        if endpoint == nil { return "Not paired" }
        if !streaming {
            switch link {
            case .rejected: return "Bench rejected the token. Pair again."
            case .unreachable(let why): return "Can't reach bench: \(why)"
            default: return "Paired, not streaming"
            }
        }
        switch link {
        case .live: return "Live · \(rttMs ?? 0) ms · \(framesSent) frames"
        case .idle: return "Connecting…"
        case .unreachable(let why): return "Can't reach bench: \(why)"
        case .rejected: return "Bench rejected the token"
        }
    }

    var standMoved: Bool { streaming && link == .live && tracking == "normal" && standMovedMm > Self.standAlarmMm }

    nonisolated static func describe(_ error: Error) -> String {
        let e = error as NSError
        if e.domain == NSURLErrorDomain {
            switch e.code {
            case NSURLErrorTimedOut: return "no answer (same Wi-Fi? bridge running?)"
            case NSURLErrorCannotConnectToHost: return "connection refused (bridge not running?)"
            case NSURLErrorCannotFindHost: return "address not found"
            case NSURLErrorNotConnectedToInternet: return "no network"
            case NSURLErrorServerCertificateUntrusted, NSURLErrorSecureConnectionFailed:
                return "HTTPS certificate not trusted; use the http:// address"
            default: break
            }
        }
        return e.localizedDescription
    }
}

/// Minimal Keychain storage for the bench token (it unlocks motion-free data, but it is still a secret).
enum Keychain {
    static func write(_ value: String, service: String) {
        delete(service)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: Data(value.utf8),
        ]
        SecItemAdd(q as CFDictionary, nil)
    }

    static func read(_ service: String) -> String? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func delete(_ service: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service]
        SecItemDelete(q as CFDictionary)
    }
}
