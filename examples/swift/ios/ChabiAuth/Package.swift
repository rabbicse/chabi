// swift-tools-version: 6.0
import PackageDescription

// Sign-in code with no user interface and no third-party dependencies, so it
// can be tested on a Mac with `swift test`, without a simulator.
let package = Package(
    name: "ChabiAuth",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "ChabiAuth", targets: ["ChabiAuth"])],
    targets: [
        .target(name: "ChabiAuth"),
        .testTarget(name: "ChabiAuthTests", dependencies: ["ChabiAuth"]),
    ]
)
