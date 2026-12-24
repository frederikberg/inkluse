// swift-tools-version: 6.2
// The Swift bindings of crates/mobile, the library the iPhone app links, compiled in Swift 6
// language mode. The app adds this folder as a local package.
//
// On Apple platforms the C side is the xcframework scripts/mobile/build-xcframework.sh makes. On
// Linux it is the host build from scripts/mobile/build-host.sh, linked through the module map in
// Sources/InkluseMobileFFI:
//   L=$PWD/../../../target/debug
//   LD_LIBRARY_PATH=$L swift test -Xlinker -L$L
import PackageDescription

#if os(Linux)
    let ffi: Target = .systemLibrary(name: "InkluseMobileFFI", path: "Sources/InkluseMobileFFI")
#else
    let ffi: Target = .binaryTarget(name: "InkluseMobileFFI", path: "InkluseMobileFFI.xcframework")
#endif

let package = Package(
    name: "InkluseMobile",
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [
        .library(name: "InkluseMobile", targets: ["InkluseMobile"])
    ],
    targets: [
        ffi,
        .target(name: "InkluseMobile", dependencies: ["InkluseMobileFFI"]),
        .testTarget(name: "InkluseMobileTests", dependencies: ["InkluseMobile"]),
    ],
    swiftLanguageModes: [.v6]
)
