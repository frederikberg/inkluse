// swift-tools-version: 6.2
import PackageDescription

// Everything about the iPhone app that can be judged without a phone lives here: sign-in, the
// setup steps, the schedule policy, what each screen shows, and the `Engine` protocol the app
// programs against together with a fake that plays every state a real run reaches. It builds and
// tests on Linux, so only the views, the Keychain and the background tasks wait for a Mac.
//
// Anything that needs an Apple-only framework is guarded with `#if canImport(…)` (the debug
// bridge's listener and the Keychain store), so an unguarded import never drags the suite onto
// a macOS runner.
//
// swift-crypto is linked on Linux only: it is CryptoKit's API where CryptoKit does not exist,
// and the one hash it is used for is the sign-in's PKCE challenge. The archive's own
// cryptography is the import library's, never this package's.

let package = Package(
    name: "InkluseKit",
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [
        .library(name: "InkluseKit", targets: ["InkluseKit"])
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.2.0")
    ],
    targets: [
        .target(
            name: "InkluseKit",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux]))
            ]
        ),
        .testTarget(name: "InkluseKitTests", dependencies: ["InkluseKit"]),
    ]
)
