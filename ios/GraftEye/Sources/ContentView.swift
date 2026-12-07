import ARKit
import GraftEyeKit
import SwiftUI

struct ARPreview: UIViewRepresentable {
    let session: ARSession

    func makeUIView(context: Context) -> ARSCNView {
        let v = ARSCNView(frame: .zero)
        v.session = session
        v.automaticallyUpdatesLighting = false
        v.rendersCameraGrain = false
        return v
    }

    func updateUIView(_ uiView: ARSCNView, context: Context) {}
}

struct ContentView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.scenePhase) private var phase
    @State private var showPairing = false
    @State private var showSettings = false
    @State private var label = ""

    var body: some View {
        GeometryReader { geo in
            ZStack {
                ARPreview(session: model.engine.session)
                    .onAppear { model.engine.setViewport(geo.size) }
                    .onChange(of: geo.size) { _, s in model.engine.setViewport(s) }

                MeasureOverlay(points: model.projected, measuring: model.measuring)
                    .contentShape(Rectangle())
                    .gesture(SpatialTapGesture().onEnded { model.tap(at: $0.location) })

                if !model.measuring {
                    Circle().stroke(.cyan.opacity(0.9), lineWidth: 2).frame(width: 22, height: 22)
                        .allowsHitTesting(false)
                }

                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 8) {
                        StatusBar()
                        if model.standMoved { StandMovedBanner() }
                        if let reason = model.trackingReason { Pill(text: reason, color: .orange) }
                        if model.thermal == .serious { Pill(text: "Phone is warm: streaming slowed to 1 frame a second", color: .orange) }
                        if let n = model.notice {
                            Pill(text: n, color: .black.opacity(0.75))
                                .onTapGesture { model.notice = nil }
                        }
                        Spacer()
                        if model.measuring { MeasureCard(label: $label) }
                        if model.endpoint == nil && !model.measuring { FirstRunCard(showPairing: $showPairing) }
                    }
                    .frame(maxWidth: 460, alignment: .leading)
                    Spacer()
                    Controls(showPairing: $showPairing, showSettings: $showSettings)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
            }
        }
        .ignoresSafeArea()
        .preferredColorScheme(.dark)
        .onAppear { model.engine.run(reset: true) }
        .onChange(of: phase) { _, p in
            if p == .active { model.engine.run(reset: true); model.clearMeasurement(note: nil) }
            if p == .background { model.stopStreaming(); model.engine.pause() }
        }
        .sheet(isPresented: $showPairing) { PairingSheet() }
        .sheet(isPresented: $showSettings) { SettingsSheet() }
    }
}

private struct StatusBar: View {
    @EnvironmentObject var model: AppModel

    var color: Color {
        if model.endpoint == nil { return .gray }
        switch model.link {
        case .live: return .green
        case .rejected, .unreachable: return .red
        case .idle: return model.streaming ? .yellow : .gray
        }
    }

    var body: some View {
        HStack(spacing: 10) {
            Circle().fill(color).frame(width: 12, height: 12)
            Text(model.statusLine).font(.callout.weight(.semibold)).lineLimit(2)
            if let d = model.centerDepthMm, !model.measuring {
                Text(formatLength(mm: Double(d)))
                    .font(.system(.callout, design: .monospaced).bold())
                    .foregroundStyle(.cyan)
            }
            if !model.hasLiDAR { Text("No LiDAR").font(.caption.bold()).foregroundStyle(.orange) }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(.ultraThinMaterial, in: Capsule())
    }
}

private struct StandMovedBanner: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
            VStack(alignment: .leading, spacing: 2) {
                Text("Stand moved \(Int(model.standMovedMm)) mm").font(.headline)
                Text("Bench views from this phone are off until it's put back or reset.").font(.caption)
            }
            Button("Reset here") { model.reanchor() }
                .buttonStyle(.borderedProminent).tint(.white).foregroundStyle(.red)
        }
        .padding(10)
        .background(.red, in: RoundedRectangle(cornerRadius: 12))
        .foregroundStyle(.white)
    }
}

struct Pill: View {
    let text: String
    let color: Color
    var body: some View {
        Text(text).font(.callout).padding(.horizontal, 12).padding(.vertical, 6)
            .background(color, in: Capsule()).foregroundStyle(.white)
    }
}

private struct Controls: View {
    @EnvironmentObject var model: AppModel
    @Binding var showPairing: Bool
    @Binding var showSettings: Bool

    var body: some View {
        VStack(spacing: 14) {
            Button { showSettings = true } label: { Image(systemName: "gearshape").frame(width: 30, height: 30) }
                .buttonStyle(.bordered).accessibilityLabel("Settings")
            Button { showPairing = true } label: { Image(systemName: "qrcode.viewfinder").frame(width: 30, height: 30) }
                .buttonStyle(.bordered).accessibilityLabel("Pair with a bench")
            Spacer()
            Button {
                model.measuring.toggle()
                if !model.measuring { model.clearMeasurement(note: nil) }
            } label: {
                VStack(spacing: 2) {
                    Image(systemName: "ruler")
                    Text("Measure").font(.caption2)
                }.frame(width: 64, height: 50)
            }
            .buttonStyle(.borderedProminent)
            .tint(model.measuring ? .cyan : .gray.opacity(0.6))
            .disabled(!model.hasLiDAR)

            Button { model.toggleStreaming() } label: {
                VStack(spacing: 2) {
                    Image(systemName: model.streaming ? "stop.fill" : "dot.radiowaves.up.forward")
                    Text(model.streaming ? "Stop" : "Stream").font(.caption2)
                }.frame(width: 64, height: 50)
            }
            .buttonStyle(.borderedProminent)
            .tint(model.streaming ? .red : .green)
            .disabled(model.endpoint == nil)
        }
        .padding(.vertical, 8)
    }
}

private struct FirstRunCard: View {
    @Binding var showPairing: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Graft Eye").font(.title2.bold())
            Text("Put this phone on a stand beside the robot and it becomes another camera for the bench, with LiDAR depth. Or tap Measure to measure things now.")
                .font(.callout)
            Text("To pair, run this on the bench computer and scan the QR it prints:").font(.callout)
            Text("node scripts/lidar-sensor-bridge.mjs").font(.system(.caption, design: .monospaced))
                .padding(6).background(.black.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
            Button("Pair with a bench") { showPairing = true }.buttonStyle(.borderedProminent)
        }
        .padding(14)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16))
    }
}

/// Dots and the line between measured points, kept on the real-world spot as the phone moves.
private struct MeasureOverlay: View {
    let points: [CGPoint?]
    let measuring: Bool

    var body: some View {
        Canvas { ctx, _ in
            guard measuring else { return }
            let pts = points.compactMap { $0 }
            if pts.count == 2 {
                var path = Path()
                path.move(to: pts[0]); path.addLine(to: pts[1])
                ctx.stroke(path, with: .color(.black.opacity(0.6)), lineWidth: 6)
                ctx.stroke(path, with: .color(.yellow), lineWidth: 3)
            }
            for (i, p) in pts.enumerated() {
                let r = CGRect(x: p.x - 9, y: p.y - 9, width: 18, height: 18)
                ctx.fill(Path(ellipseIn: r), with: .color(i == 0 ? .cyan : .yellow))
                ctx.stroke(Path(ellipseIn: r), with: .color(.black), lineWidth: 2)
            }
        }
    }
}

private struct MeasureCard: View {
    @EnvironmentObject var model: AppModel
    @Binding var label: String

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let m = model.measurement {
                HStack(alignment: .firstTextBaseline) {
                    Text(formatLength(mm: m.distanceMm)).font(.system(size: 40, weight: .bold, design: .rounded))
                    Text(m.quality == .good ? "GOOD" : "CHECK")
                        .font(.caption.bold()).padding(.horizontal, 8).padding(.vertical, 3)
                        .background(m.quality == .good ? Color.green : Color.orange, in: Capsule())
                }
                Text("Up/down \(formatLength(mm: m.verticalMm)) · Across \(formatLength(mm: m.horizontalMm))")
                    .font(.callout.monospacedDigit())
                Text("A at \(formatLength(mm: m.a.sample.medianMm)) · B at \(formatLength(mm: m.b.sample.medianMm)) from the phone")
                    .font(.caption).foregroundStyle(.secondary)
                ForEach(m.concerns, id: \.self) { c in
                    Label(c, systemImage: "exclamationmark.circle").font(.caption).foregroundStyle(.orange)
                }
                if model.endpoint != nil {
                    HStack {
                        TextField("Label (e.g. gripper to table)", text: $label)
                            .textFieldStyle(.roundedBorder).font(.callout)
                        Button(model.sentMeasurement ? "Sent" : "Send to bench") { model.sendMeasurement(label: label) }
                            .buttonStyle(.borderedProminent).disabled(model.sentMeasurement)
                    }
                }
                Button("New measurement") { model.clearMeasurement(note: nil) }.font(.callout)
            } else {
                Text(model.pointA == nil ? "Tap the first point" : "Tap the second point").font(.title3.bold())
                Text("Points stay on the real spot, so you can step back to fit both in view. Depth only, information only: not a safety measurement.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(14)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16))
    }
}
