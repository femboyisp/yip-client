// swift-tools-version: 5.9
// yip v0.2.1
import PackageDescription
import Foundation

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let xcframeworkPath = "\(packageDir)/gen/apple/YipCore.xcframework"
let hasXCFramework = FileManager.default.fileExists(atPath: xcframeworkPath)

let coreDependency: Target.Dependency = hasXCFramework ? "YipCore" : "CYipCore"

var packageTargets: [Target] = [
    .target(
        name: "CYipCore",
        path: "gen/apple/CYipCore",
        publicHeadersPath: "include"
    ),
    .target(
        name: "YipShared",
        path: "gen/apple/YipShared",
        exclude: [
            "Package.swift",
            "Tests",
        ]
    ),
    .target(
        name: "YipPacketTunnel",
        dependencies: [
            coreDependency,
            "YipShared",
        ],
        path: "gen/apple/YipPacketTunnel",
        exclude: [
            "Info.plist",
            "YipPacketTunnel.entitlements",
            "BridgingHeader.h",
        ],
        resources: [
            .copy("PrivacyInfo.xcprivacy"),
        ]
    ),
    .target(
        name: "YipApp",
        dependencies: [
            coreDependency,
            "YipShared",
        ],
        path: "gen/apple/YipApp",
        exclude: [
            "Info.plist",
            "YipApp.entitlements",
        ],
        resources: [
            .copy("PrivacyInfo.xcprivacy"),
        ]
    ),
]

if hasXCFramework {
    packageTargets.insert(
        .binaryTarget(
            name: "YipCore",
            path: "gen/apple/YipCore.xcframework"
        ),
        at: 0
    )
}

let package = Package(
    name: "YipApp",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "YipApp",
            targets: ["YipApp"]
        ),
        .library(
            name: "YipPacketTunnel",
            targets: ["YipPacketTunnel"]
        ),
    ],
    targets: packageTargets
)
