// swift-tools-version:6.0
// Copyright (c) 2026 Joshua D. Miller. MIT License.
// LAPSCore: the platform-independent core of LAPSLens (formerly LAPS for macOS)
// (format decoders, Windows time helpers, phonetic readout).
// Kept free of AppKit/SwiftUI and networking so it builds and tests
// on Linux CI as well as macOS.
import PackageDescription

let package = Package(
    name: "LAPSCore",
    platforms: [
        .macOS(.v14),
        .iOS(.v17)
    ],
    products: [
        .library(name: "LAPSCore", targets: ["LAPSCore"])
    ],
    dependencies: [
        // CryptoKit's API on every platform (CryptoKit itself on Apple).
        .package(url: "https://github.com/apple/swift-crypto.git", "3.3.0"..<"5.0.0"),
        // FFC Diffie-Hellman for encrypted Windows LAPS (no modexp in CryptoKit).
        .package(url: "https://github.com/attaswift/BigInt.git", from: "5.3.0")
    ],
    targets: [
        .target(name: "LAPSCore", dependencies: [
            .product(name: "Crypto", package: "swift-crypto"),
            .product(name: "BigInt", package: "BigInt")
        ]),
        .testTarget(name: "LAPSCoreTests", dependencies: ["LAPSCore"])
    ],
    swiftLanguageModes: [.v6]
)
