// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "UVProOfflineSimulator",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "uvpro-workbench", targets: ["UVProVirtualWorkbench"]),
        .executable(name: "uvpro-prepare", targets: ["UVProPrepare"])
    ],
    targets: [
        .target(name: "UVProRecoveredCore"),
        .target(name: "UVProFirmwareKit", dependencies: ["UVProRecoveredCore"]),
        .executableTarget(name: "UVProPrepare", dependencies: ["UVProFirmwareKit"]),
        .executableTarget(name: "UVProVirtualWorkbench"),
        .testTarget(name: "UVProVirtualWorkbenchTests", dependencies: ["UVProVirtualWorkbench"])
    ]
)
