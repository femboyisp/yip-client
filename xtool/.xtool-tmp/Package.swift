// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "YipApp-Builder",
    platforms: [
        .iOS("17.0"),
    ],
    dependencies: [
        .package(name: "RootPackage", path: "../.."),
    ],
    targets: [
        .executableTarget(
    name: "YipApp-App",
    dependencies: [
        .product(name: "YipApp", package: "RootPackage"),
    ],
    linkerSettings: [
    .unsafeFlags([
        "-Xlinker", "-rpath", "-Xlinker", "@executable_path/Frameworks",
        "-Xlinker", "-headerpad_max_install_names",
    ]),
]
),
.executableTarget(
    name: "YipPacketTunnel-Extension",
    dependencies: [
        .product(name: "YipPacketTunnel", package: "RootPackage"),
    ],
    linkerSettings: [
    // Link to Foundation framework which implements the _NSExtensionMain entrypoint
    .linkedFramework("Foundation"),
    .unsafeFlags([
        // Set the entry point to Foundation`_NSExtensionMain
        "-Xlinker", "-e", "-Xlinker", "_NSExtensionMain",
        // Include frameworks that the host app may use
        "-Xlinker", "-rpath", "-Xlinker", "@executable_path/../../Frameworks",
        // ...as well as our own
        "-Xlinker", "-rpath", "-Xlinker", "@executable_path/Frameworks",
        "-Xlinker", "-headerpad_max_install_names",
    ]),
]
)
    ]
)
