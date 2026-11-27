// swift-tools-version: 5.9
// yip v0.2.0
import PackageDescription
import Foundation

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let targetLibDir = "\(packageDir)/target/aarch64-apple-ios/release"

let package = Package(
    name: "YipApp",
    platforms: [
        .iOS(.v17),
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
    targets: [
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
                "CYipCore",
                "YipShared",
            ],
            path: "gen/apple/YipPacketTunnel",
            exclude: [
                "Info.plist",
                "YipPacketTunnel.entitlements",
                "BridgingHeader.h",
            ],
            linkerSettings: [
                .unsafeFlags([
                    "-L\(targetLibDir)",
                    "-lyip_core",
                    "-Xlinker", "-headerpad_max_install_names",
                ]),
            ]
        ),
        .target(
            name: "YipApp",
            dependencies: [
                "CYipCore",
                "YipShared",
            ],
            path: "gen/apple/YipApp",
            exclude: [
                "Info.plist",
                "YipApp.entitlements",
            ],
            linkerSettings: [
                .unsafeFlags([
                    "-L\(targetLibDir)",
                    "-lyip_core",
                    "-Xlinker", "-headerpad_max_install_names",
                ]),
            ]
        ),
    ]
)
