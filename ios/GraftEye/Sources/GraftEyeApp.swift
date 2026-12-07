import SwiftUI

@main
struct GraftEyeApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                // graft-lidar://pair?url=...&token=... opened from Camera, Messages or AirDrop.
                .onOpenURL { model.handleOpenURL($0) }
        }
    }
}
