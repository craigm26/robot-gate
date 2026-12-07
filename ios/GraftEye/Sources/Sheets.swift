import GraftEyeKit
import SwiftUI

struct PairingSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var scanning = true
    @State private var address = ""
    @State private var token = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Group {
                if scanning {
                    ZStack(alignment: .bottom) {
                        QRScannerSheet { code in
                            if let e = model.pair(with: code) { error = e } else { dismiss() }
                        }
                        .ignoresSafeArea()
                        VStack(spacing: 8) {
                            if let error { Pill(text: error, color: .red) }
                            Text("Point at the QR the bench bridge prints.").font(.callout)
                                .padding(8).background(.ultraThinMaterial, in: Capsule())
                            Button("Type it instead") { scanning = false }.buttonStyle(.bordered)
                        }.padding()
                    }
                } else {
                    Form {
                        Section {
                            TextField("Pairing link, or address like 192.168.1.20:8788", text: $address)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                                .keyboardType(.URL)
                            SecureField("Sensor token (if the link has none)", text: $token)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                        } footer: {
                            Text("The bridge prints the address and token when it starts. The token is also in .robot-gate/lidar_sensor.token on the bench computer.")
                        }
                        if let error { Text(error).foregroundStyle(.red) }
                        Button("Pair") {
                            if let e = model.pair(with: address, typedToken: token) { error = e } else { dismiss() }
                        }.disabled(address.isEmpty)
                        Button("Scan a QR instead") { scanning = true; error = nil }
                    }
                }
            }
            .navigationTitle("Pair with a bench")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
        // The QR scanner needs the camera, which ARKit holds; release it while this sheet is up.
        .onAppear { model.stopStreaming(); model.engine.pause() }
        .onDisappear { model.engine.run(reset: true); model.clearMeasurement(note: nil) }
    }
}

struct SettingsSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Bench") {
                    if let ep = model.endpoint {
                        LabeledContent("Address", value: ep.baseURL.absoluteString)
                        LabeledContent("Bridge", value: model.benchSchema ?? "not checked")
                        Button("Check connection") { Task { await model.checkHealth() } }
                        ShareLink("Share pairing link with another phone", item: ep.pairingLink)
                        Button("Forget this bench", role: .destructive) { model.forgetBench() }
                    } else {
                        Text("Not paired.")
                    }
                }
                Section {
                    HStack {
                        Text("Frames a second")
                        Slider(value: $model.hz, in: 1...5, step: 1)
                        Text("\(Int(model.hz))").monospacedDigit().frame(width: 24)
                    }
                } header: { Text("Streaming") } footer: {
                    Text("Higher rates warm the phone faster. Graft Eye drops to 1 a second when the phone gets warm and stops if it gets hot. Mount it in landscape with the charging port on the right so the bench sees the picture upright.")
                }
                Section("Safety") {
                    Text("Graft Eye is a camera and a depth estimate for people and the Workbench to look at. It gives no PL or SIL credit, never moves the robot, and never replaces a hardwired ISO 13850 emergency stop or guarding.")
                        .font(.callout)
                }
                Section {
                    LabeledContent("Version", value: model.engine.appVersion)
                    LabeledContent("LiDAR", value: model.hasLiDAR ? "yes" : "no (camera only)")
                    Link("Source and docs", destination: URL(string: "https://github.com/craigm26/robot-gate/tree/main/ios")!)
                }
            }
            .navigationTitle("Graft Eye")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }
}
