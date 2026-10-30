// swift-tools-version: 6.0
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "ragnarok-grf",
    platforms: [
        .macOS(.v12),
        .iOS(.v15),
    ],
    products: [
        .library(
            name: "RagnarokGRF",
            targets: ["RagnarokGRF"]
        ),
    ],
    targets: [
        .target(
            name: "CRagnarokGRF",
            exclude: [
                "lz4/LICENSE",
                "lz4/lz4.c",
                "xxhash/LICENSE",
            ],
            linkerSettings: [
                .linkedLibrary("z"),
            ]
        ),
        .target(
            name: "RagnarokGRF",
            dependencies: [
                "CRagnarokGRF",
            ]
        ),
        .testTarget(
            name: "RagnarokGRFTests",
            dependencies: ["RagnarokGRF"],
            resources: [
                .copy("Resources/data"),
                .copy("Resources/protected-grf.bin"),
                .copy("Resources/test102.grf"),
                .copy("Resources/test103.grf"),
                .copy("Resources/test200.grf"),
                .copy("Resources/test300.grf"),
            ]
        ),
    ]
)
