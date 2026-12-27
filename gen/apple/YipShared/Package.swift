// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "YipShared",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "YipShared",
            targets: ["YipShared"]
        ),
    ],
    targets: [
        .target(
            name: "YipShared",
            path: ".",
            exclude: [
                "Package.swift",
                "Tests",
            ],
            sources: [
                "BoundedRead.swift",
                "KeychainVault.swift",
                "KeyBackupJson.swift",
                "Models.swift",
                "QrParser.swift",
                "TicketEnrolment.swift",
            ]
        ),
        .testTarget(
            name: "YipSharedTests",
            dependencies: ["YipShared"],
            path: "Tests"
        ),
    ]
)
