// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SteeryGuardBridge",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "SteeryGuardIPC", targets: ["SteeryGuardIPC"]),
        .library(name: "SteeryGuardBridge", targets: ["SteeryGuardBridge"]),
        .library(name: "SteeryGuardUI", targets: ["SteeryGuardUI"]),
        .library(name: "SteeryGuardHost", targets: ["SteeryGuardHost"]),
        .library(name: "SteeryWebHost", targets: ["SteeryWebHost"]),
        .executable(name: "steery-launcher", targets: ["SteeryLauncher"]),
        .executable(name: "steery-guard-host", targets: ["SteeryGuardHostCLI"]),
        .executable(name: "steery-web-host", targets: ["SteeryWebHostCLI"]),
    ],
    targets: [
        .target(
            name: "SteeryGuardIPC"
        ),
        .target(
            name: "CSteeryGuardCore",
            publicHeadersPath: "include"
        ),
        .target(
            name: "SteeryGuardBridge",
            dependencies: ["CSteeryGuardCore", "SteeryGuardIPC"],
            linkerSettings: [
                .linkedFramework("Security", .when(platforms: [.macOS])),
                .linkedFramework("CoreFoundation", .when(platforms: [.macOS])),
                .linkedLibrary("bsm", .when(platforms: [.macOS])),
            ]
        ),
        .target(
            name: "SteeryGuardUI",
            dependencies: ["SteeryGuardBridge"]
        ),
        .target(
            name: "SteeryGuardHost",
            dependencies: ["SteeryGuardBridge", "SteeryGuardUI"]
        ),
        .target(
            name: "SteeryWebHost",
            dependencies: ["SteeryGuardBridge"]
        ),
        .executableTarget(
            name: "SteeryLauncher",
            dependencies: ["SteeryGuardBridge"]
        ),
        .executableTarget(
            name: "SteeryGuardHostCLI",
            dependencies: ["SteeryGuardHost", "SteeryGuardUI", "SteeryGuardBridge"]
        ),
        .executableTarget(
            name: "SteeryWebHostCLI",
            dependencies: ["SteeryWebHost", "SteeryGuardBridge"]
        ),
    ]
)
