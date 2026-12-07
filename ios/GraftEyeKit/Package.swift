// swift-tools-version:5.9
import PackageDescription

// GraftEyeKit holds everything in Graft Eye that does not need ARKit or UIKit:
// pairing links, depth encoding and sampling, camera geometry, measurements and
// the bridge's wire format. It builds and tests on Linux, so the maths is checked
// on the Pi before any Mac build.
let package = Package(
    name: "GraftEyeKit",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [
        .library(name: "GraftEyeKit", targets: ["GraftEyeKit"]),
    ],
    targets: [
        .target(name: "GraftEyeKit"),
        .testTarget(name: "GraftEyeKitTests", dependencies: ["GraftEyeKit"]),
    ]
)
